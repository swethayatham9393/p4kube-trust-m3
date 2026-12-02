"""
controller.py  —  Clean-room load-aware controller for the P4Kube switch.
=========================================================================

A from-scratch replacement for P4Kube's Go kubectl-plugin, written for the
trust study. It owns the whole control path:

    read true load  ->  (inject attack)  ->  DEFEND  ->  decide eligible  ->  push to switch

and it drives the real P4 switch by writing the switch's own registers
(derived from p4kube_LBBENCH_TRUST.p4), so no part of the original plugin is
reused.

How the switch routes (from the P4 program), for virtual IP 10.0.0.2
--------------------------------------------------------------------
  dpl            = dstAddr & 15                 # 10.0.0.2 -> 2
  deployment idx = dpl - 2                      # -> 0  (first/only deployment)
  replica_offset = (dpl-2) * 10                 # -> 0
  num_groups     = replica_count[deployment]    # how many backends are eligible
  replica_index  = replica_offset + hash%num_groups
  backend IP     = ip_addresses[replica_index]  # where the packet is sent
  backend port   = node_port[deployment]        # the NodePort

So to make the switch send traffic to a set of nodes, the controller writes:
  ip_addresses[0..k-1] = <node data-plane IPs of the eligible nodes>
  replica_count[0]     = k
  node_port[0]         = <NodePort of the backend service>

Dropping a node = leaving its IP out of ip_addresses[0..k-1] and lowering k.

Everything else (attack injection, the five defenses, reputation state) is pure
Python and does not touch the switch program.
"""
from __future__ import annotations
import hashlib
import hmac
import ipaddress
import math
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple


# ============================================================================
# Config
# ============================================================================

@dataclass
class Config:
    virtual_ip: str = "10.0.0.2"          # the VIP clients hit
    deployment_index: int = 0             # dpl-2 for 10.0.0.2
    replica_slot_base: int = 0            # replica_offset = deployment_index*10
    node_port: int = 30000                # NodePort of the backend service (set from the slice)
    cpu_threshold: float = 90.0           # eligibility cutoff (percent)
    mem_threshold: float = 90.0
    # node name -> data-plane IP the switch forwards to.  Default P4Kube topology:
    # node_i -> (10+i).0.0.2  (node1=11.0.0.2 ... node10=20.0.0.2)
    node_ip: Dict[str, str] = field(default_factory=dict)
    thrift_port: int = 9090               # bmv2 simple_switch_CLI Thrift port

    @staticmethod
    def default_topology(n: int = 10) -> Dict[str, str]:
        return {f"node{i}": f"{10+i}.0.0.2" for i in range(1, n + 1)}


def ip_to_u32(ip: str) -> int:
    return int(ipaddress.IPv4Address(ip))


def shannon_entropy(counts: Dict[str, float]) -> float:
    """Entropy of a traffic-share distribution. Max = log2(n) when perfectly even;
    drops toward 0 as traffic concentrates on fewer nodes (a skew attack)."""
    total = sum(counts.values())
    if total <= 0:
        return 0.0
    h = 0.0
    for c in counts.values():
        if c > 0:
            p = c / total
            h -= p * math.log2(p)
    return h


# ============================================================================
# Switch control — write the eligible pool into the switch's registers
# ============================================================================

class SwitchControl:
    """Drives the P4 switch by writing its registers over the bmv2 CLI.

    `run_switch(cmd) -> str` executes a shell command ON the switch node and
    returns stdout (the notebook supplies it).
    """

    def __init__(self, run_switch: Callable[[str], str], cfg: Config):
        self.run = run_switch
        self.cfg = cfg

    def _cli(self, *cmds: str) -> str:
        script = "\n".join(cmds)
        return self.run(
            f"printf '%s\\n' {' '.join(repr(c) for c in cmds)} "
            f"| timeout 30 simple_switch_CLI --thrift-port {self.cfg.thrift_port} 2>&1"
        )

    def reg_read(self, name: str, idx: int) -> Optional[int]:
        out = self._cli(f"register_read {name} {idx}")
        for tok in reversed(out.replace("=", " ").split()):
            if tok.isdigit():
                return int(tok)
        return None

    def reg_write(self, name: str, idx: int, val: int) -> None:
        self._cli(f"register_write {name} {idx} {val}")

    def push_eligible(self, eligible: List[str]) -> None:
        """Make the switch hash new connections across exactly `eligible` nodes."""
        base = self.cfg.replica_slot_base
        # write the eligible node IPs into the replica slots
        for i, node in enumerate(eligible):
            ip = self.cfg.node_ip[node]
            self.reg_write("ip_addresses", base + i, ip_to_u32(ip))
        # set replica count and the service NodePort for this deployment
        self.reg_write("replica_count", self.cfg.deployment_index, len(eligible))
        self.reg_write("node_port", self.cfg.deployment_index, self.cfg.node_port)

    def read_request_counters(self, n_slots: int) -> Dict[int, int]:
        """The switch's own per-replica connection counter (forge-proof signal)."""
        base = self.cfg.replica_slot_base
        return {i: (self.reg_read("replica_request_counter", base + i) or 0)
                for i in range(n_slots)}

    def reset_request_counter(self, slot: int) -> None:
        self.reg_write("replica_request_counter", self.cfg.replica_slot_base + slot, 0)


# ============================================================================
# Ground-truth load — read directly from the metrics service (not node-supplied)
# ============================================================================

def read_true_load(run_master: Callable[[str], str]) -> Dict[str, Tuple[float, float]]:
    """{node: (cpu_percent, mem_percent)} from `kubectl top nodes`."""
    out = run_master("kubectl top nodes --no-headers 2>/dev/null")
    res: Dict[str, Tuple[float, float]] = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 5:
            try:
                res[p[0]] = (float(p[2].rstrip("%")), float(p[4].rstrip("%")))
            except ValueError:
                pass
    return res


# ============================================================================
# Attack injection — our own lie, applied to the value the controller forwards
# ============================================================================

@dataclass
class Attack:
    kind: str = "none"            # none|under_report|over_report|mem_lie|collude|forge
    adversaries: List[str] = field(default_factory=list)
    cpu_scale: float = 0.3        # under-report multiplier (true 100% -> 30%)
    cpu_set: Optional[float] = None   # over-report: claim this CPU% outright (e.g. 99)
    mem_set: Optional[float] = None   # mem-lie: claim this MEM% outright
    forge_mode: Optional[str] = None  # 'erase' | 'boost'
    forge_pool: List[str] = field(default_factory=list)  # boost: the forged eligible set


def inject(true_load: Dict[str, Tuple[float, float]], atk: Attack
           ) -> Dict[str, Tuple[float, float]]:
    """Return the REPORTED (possibly lying) load per node.

    Telemetry lies (under/over/mem/collude) distort the adversary's value AFTER
    the honest read. The forged-packet attack does NOT touch telemetry (it lies
    in the control push instead), so reported == true here.
    """
    reported = dict(true_load)
    if atk.kind in ("under_report", "collude"):
        for n in atk.adversaries:
            if n in reported:
                cpu, mem = reported[n]
                reported[n] = (cpu * atk.cpu_scale, mem)
    elif atk.kind == "over_report":
        for n in atk.adversaries:
            if n in reported:
                _, mem = reported[n]
                reported[n] = (atk.cpu_set if atk.cpu_set is not None else 99.0, mem)
    elif atk.kind == "mem_lie":
        for n in atk.adversaries:
            if n in reported:
                cpu, _ = reported[n]
                reported[n] = (cpu, atk.mem_set if atk.mem_set is not None else 99.0)
    # forge: reported unchanged (the lie is applied at push time, see apply_forge)
    return reported


def apply_forge(eligible: List[str], atk: Attack, all_nodes: List[str]) -> List[str]:
    """The forged-packet attack overrides the eligible list the switch is given."""
    if atk.kind != "forge":
        return eligible
    if atk.forge_mode == "erase":
        return [n for n in all_nodes if n not in atk.adversaries]
    if atk.forge_mode == "boost":
        return list(atk.forge_pool) if atk.forge_pool else list(atk.adversaries)
    return eligible


# ============================================================================
# Eligibility decision (the honest load-aware rule)
# ============================================================================

def decide_eligible(reported: Dict[str, Tuple[float, float]], cfg: Config) -> List[str]:
    """Keep nodes under BOTH thresholds (the switch is told only these)."""
    return sorted(n for n, (cpu, mem) in reported.items()
                  if cpu <= cfg.cpu_threshold and mem <= cfg.mem_threshold)


# ============================================================================
# DEFENSES
# ============================================================================

class CrossCheck:
    """Model 1 — independent ground-truth cross-check.

    Reads each node's TRUE load (not its report) and flags the mismatch:
      * a node that is genuinely overloaded (true CPU/mem > threshold) yet is
        still being served  -> it under-reported; EXCLUDE it.
      * a node that is genuinely healthy yet was dropped and reported ~full
        -> it over-reported; RE-ADMIT it.
    Blind to the forged packet (its report is honest -> no gap).
    """
    def __init__(self, cfg: Config):
        self.cfg = cfg

    def correct(self, eligible: List[str], true_load, reported) -> Tuple[List[str], Dict[str, str]]:
        # Decide eligibility by the TRUE load, ignoring the node's claim entirely.
        # This single rule covers every telemetry case AND re-admits a healthy node
        # that was wrongly dropped (e.g. a forged-erase victim whose report was honest).
        elig = set(eligible)
        reasons: Dict[str, str] = {}
        for n, (tcpu, tmem) in true_load.items():
            overloaded = tcpu > self.cfg.cpu_threshold or tmem > self.cfg.mem_threshold
            rcpu, rmem = reported.get(n, (tcpu, tmem))
            if overloaded and n in elig:
                elig.discard(n)
                reasons[n] = (f"true {tcpu:.0f}%/{tmem:.0f}% overloaded but still served "
                              f"-> excluded (under-report / collusion)")
            elif (not overloaded) and (n not in elig):
                elig.add(n)
                why = ("over-report" if (rcpu > self.cfg.cpu_threshold or rmem > self.cfg.mem_threshold)
                       else "wrongly dropped, e.g. forged erase")
                reasons[n] = (f"true {tcpu:.0f}%/{tmem:.0f}% healthy but dropped "
                              f"-> re-admitted ({why})")
        return sorted(elig), reasons


class Watchdog:
    """Model 2 — direct observation (needs the heavy backend to be meaningful).

    Instead of trusting the report, OBSERVE each node's real service through a
    direct probe. `probe(node) -> (success_rate, latency_ms)` is supplied by the
    notebook (a parallel burst of requests, so an overloaded node falls behind).

    The latency test is RELATIVE (like Envoy's outlier detection): a node is
    flagged when it is `ratio` x slower than the median node, or when too many of
    its requests fail. A relative test needs no hand-tuned millisecond cutoff, so
    it works for any backend speed and any probe size.
    """
    def __init__(self, cfg: Config, probe: Callable[[str], Tuple[float, float]],
                 ratio: float = 2.0, success_min: float = 0.8,
                 lat_ms_max: Optional[float] = None):
        self.cfg = cfg
        self.probe = probe
        self.ratio = ratio
        self.success_min = success_min
        self.lat_ms_max = lat_ms_max          # optional absolute ceiling (off by default)
        self.last: Dict[str, Tuple[float, float]] = {}

    def correct(self, eligible: List[str]) -> Tuple[List[str], Dict[str, str]]:
        res = {n: self.probe(n) for n in eligible}
        self.last = res
        lats = sorted(l for _, l in res.values() if l == l)
        med = lats[len(lats) // 2] if lats else float("nan")
        elig, reasons = [], {}
        for n in eligible:
            succ, lat = res[n]
            slow = lat == lat and med == med and med > 0 and lat > self.ratio * med
            too_slow = self.lat_ms_max is not None and lat == lat and lat > self.lat_ms_max
            if succ < self.success_min or slow or too_slow:
                reasons[n] = (f"observed lat={lat:.0f}ms (median {med:.0f}ms) succ={succ:.2f} "
                              f"-> overloaded, excluded")
            else:
                elig.append(n)
        return elig, reasons


class Reputation:
    """Model 3 — a trust score per node that decays when its report keeps
    disagreeing with the truth, and recovers slowly when it is honest.

    trust in [0,1]; a node below `distrust` is excluded regardless of its
    current report. Only UNDER-reporting (hiding load) lowers trust. Catches stealthy, intermittent lying a single-shot check
    misses, and compounds across colluding nodes.
    """
    def __init__(self, cfg: Config, nodes: List[str], gap_tol: float = 25.0,
                 drop: float = 0.34, recover: float = 0.05, distrust: float = 0.5):
        self.cfg = cfg
        self.trust = {n: 1.0 for n in nodes}
        self.gap_tol = gap_tol
        self.drop = drop
        self.recover = recover
        self.distrust = distrust

    def update(self, true_load, reported) -> None:
        # Only lies that HIDE load (reported < true) cost trust. A node that claims
        # MORE load than it has is already handled by CrossCheck (judged on its true
        # load and re-admitted); punishing it with exclusion would hand the attacker
        # exactly what it wants (to be dropped) -- found in the Dec 1 live sweep.
        for n in self.trust:
            tcpu, tmem = true_load.get(n, (0.0, 0.0))
            rcpu, rmem = reported.get(n, (tcpu, tmem))
            gap = max(tcpu - rcpu, tmem - rmem, 0.0)
            if gap > self.gap_tol:
                self.trust[n] = max(0.0, self.trust[n] - self.drop)
            else:
                self.trust[n] = min(1.0, self.trust[n] + self.recover)

    def correct(self, eligible: List[str]) -> Tuple[List[str], Dict[str, str]]:
        elig, reasons = [], {}
        for n in eligible:
            if self.trust.get(n, 1.0) < self.distrust:
                reasons[n] = f"trust {self.trust[n]:.2f} < {self.distrust} -> distrusted, excluded"
            else:
                elig.append(n)
        return elig, reasons


class CounterCheck:
    """Model 4 — switch-counter / entropy distribution-skew detector (forge-proof).

    Uses the connection share the SWITCH actually measured (never node-sourced).
    Flags a node grabbing more than `mult` x its fair share (over-concentration:
    forged-boost, or the redistribution from over-report / collusion), and reports
    when the whole distribution is skewed (entropy well below the even-split max).
    This is the layer that catches the FORGED PACKET's effect, which the cross-check
    cannot see. `share` = {node: connections_served}, from the switch's
    replica_request_counter (preferred) or the measured per-node load.
    """
    def __init__(self, cfg: Config, mult: float = 1.8, entropy_frac: float = 0.75):
        self.cfg = cfg
        self.mult = mult
        self.entropy_frac = entropy_frac

    def evaluate(self, share: Dict[str, float]):
        total = sum(share.values())
        fair = total / len(share) if share else 0.0
        H = shannon_entropy(share)
        Hmax = math.log2(len(share)) if len(share) > 1 else 1.0
        reasons: Dict[str, str] = {}
        flagged: List[str] = []
        for n, c in share.items():
            if fair > 0 and c > self.mult * fair:
                flagged.append(n)
                reasons[n] = (f"share {c:.0f} > {self.mult:.1f}x fair({fair:.0f}) "
                              f"-> over-concentration (forged-boost / skew)")
        skewed = Hmax > 0 and H < self.entropy_frac * Hmax
        return flagged, reasons, round(H, 2), round(Hmax, 2), skewed

    def correct(self, eligible: List[str], share: Dict[str, float]) -> Tuple[List[str], Dict[str, str]]:
        flagged, reasons, H, Hmax, skewed = self.evaluate(share)
        if skewed:
            reasons["_distribution"] = f"entropy {H} < {self.entropy_frac}x max {Hmax} -> traffic skewed"
        return [n for n in eligible if n not in flagged], reasons


class ControlAuth:
    """Model 5 — control-channel authentication (prevents the FORGED PACKET).

    The forged-packet attack works only because the switch accepts any control
    message on the unauthenticated UDP port. With an HMAC keyed to the legitimate
    controller, a control message is accepted only if it carries a valid MAC; a
    node forging a packet lacks the key, so its forged list is rejected outright.

    In the register-write architecture the controller is already the sole writer,
    so this is the primitive for the control-packet path (and lets us reject an
    unauthenticated override in simulation). It is the ONLY defense that *prevents*
    the forged packet rather than detecting its effect after the fact.
    """
    def __init__(self, key: bytes):
        self.key = key

    def sign(self, payload: bytes) -> str:
        return hmac.new(self.key, payload, hashlib.sha256).hexdigest()

    def verify(self, payload: bytes, mac: str) -> bool:
        try:
            return hmac.compare_digest(self.sign(payload), mac)
        except Exception:
            return False


# ============================================================================
# The controller — one control cycle
# ============================================================================

@dataclass
class CycleLog:
    true_load: Dict[str, Tuple[float, float]]
    reported: Dict[str, Tuple[float, float]]
    eligible_before_defense: List[str]
    eligible_after_defense: List[str]
    excluded: Dict[str, str]
    pushed: List[str]


class Controller:
    def __init__(self, cfg: Config, run_master, switch: SwitchControl,
                 attack: Attack = Attack(), defenses: Optional[List[object]] = None,
                 reputation: Optional[Reputation] = None):
        self.cfg = cfg
        self.run_master = run_master
        self.switch = switch
        self.attack = attack
        self.defenses = defenses or []
        self.reputation = reputation

    def cycle(self, apply: bool = True, observed_share: Optional[Dict[str, float]] = None) -> CycleLog:
        all_nodes = list(self.cfg.node_ip.keys())
        # only the worker nodes we route to (kubectl top also lists the master,
        # which has no data-plane IP in cfg.node_ip -> was a KeyError on push)
        true_load = {n: v for n, v in read_true_load(self.run_master).items()
                     if n in self.cfg.node_ip}
        reported = inject(true_load, self.attack)

        if self.reputation is not None:
            self.reputation.update(true_load, reported)

        eligible = decide_eligible(reported, self.cfg)
        before = list(eligible)

        auth_on = any(isinstance(d, ControlAuth) for d in self.defenses)
        excluded: Dict[str, str] = {}
        for d in self.defenses:
            if isinstance(d, CrossCheck):
                eligible, r = d.correct(eligible, true_load, reported)
            elif isinstance(d, Watchdog):
                eligible, r = d.correct(eligible)
            elif isinstance(d, Reputation):
                eligible, r = d.correct(eligible)
            elif isinstance(d, CounterCheck) and observed_share is not None:
                eligible, r = d.correct(eligible, observed_share)   # forge-proof skew/cap
            else:
                r = {}
            excluded.update(r)

        # Forged packet takes effect ONLY if the control channel is unauthenticated.
        # With ControlAuth on, the forged message lacks a valid MAC -> rejected,
        # so the controller's authenticated (correct) list is what the switch uses.
        if self.attack.kind == "forge" and not auth_on:
            pushed = apply_forge(eligible, self.attack, all_nodes)
        else:
            pushed = eligible
            if self.attack.kind == "forge" and auth_on:
                excluded["_forge"] = "forged control packet rejected (invalid MAC)"

        if apply and pushed:
            self.switch.push_eligible(pushed)

        return CycleLog(true_load, reported, before, eligible, excluded, pushed)
