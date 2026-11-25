"""
lbbench_trust.py - Trust / robustness study for P4Kube's load-aware mode
========================================================================

Milestone 3 contribution (CN project, P4Kube), by Swetha Yerramasu.

Background
----------
P4Kube's load-aware (LA) mode drops a worker node from the replica list when
its reported CPU is above 90%. That decision trusts the load number the kubectl
plugin reads from metrics-server and forwards to the switch over an
unauthenticated UDP control packet (10.0.0.1:7777). Nothing checks whether the
reported load is accurate.

This module studies what happens when that number is NOT accurate, and adds a
switch-observable cross-check that restores fairness without trusting the
reported load.

It extends M2's lbbench (per-node accounting + Jain fairness); it imports from
lbbench.py and adds only the trust-specific parts.

Three measured conditions
--------------------------
  baseline  : stock LA mode, honest telemetry           (M2 behaviour)
  degraded  : one node under-reports CPU, LA keeps
              steering connections to it                 (fairness drops)
  defended  : the cross-check detects the mismatch and
              excludes the node                          (fairness recovers)

The "degraded" condition is produced by main.go_LBBENCH_TRUST (the telemetry
knob LBT_NODE / LBT_CPU_SCALE). No forged packets and no external attacker: it
is a reproducible fault injected into our own plugin build on our own slice, so
the study is fully repeatable.

Defense (cross-check)
---------------------
The reported CPU can be wrong, but a node that is really overloaded cannot hide
how it actually serves traffic. The defense observes, per node, an independent
responsiveness signal (direct probe latency / success, which does not go
through the trusted metrics path) and compares it against the share of
connections the switch is sending that node. A node that receives a full share
but is not keeping up is distrusted and excluded, regardless of what CPU it
reported. The decision logic (`TrustDefense.evaluate`) is pure and unit-tested;
`TrustDefense.enforce` pushes the corrected list through the normal control
path on the live slice.
"""

from __future__ import annotations

import json
import statistics
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set

# Reuse everything from the M2 harness.
from lbbench import (  # noqa: F401
    LBBench,
    RunResult,
    jain_index,
    imbalance,
    parse_ab,
    _run,
    plot_summary,
    plot_distribution,
)


# ======================================================================================
# Plugin build helpers (degraded vs. healthy telemetry)
# ======================================================================================

PLUGIN_DIR = "/home/ubuntu/P4Kube/kubectl-plugin"


def _build_and_restart(master, main_src: str, env: str = "") -> None:
    """Copy a main.go variant, rebuild the Go plugin and restart it.

    Mirrors lbbench.p4kube_set_mode so behaviour matches the M2 runs exactly;
    `env` injects the telemetry knob for the degraded condition.
    """
    master.execute(
        f"""
pkill -f kubectl-p4_loadbalancer
export PATH="{PLUGIN_DIR}:/usr/local/go/bin:$PATH"
cd {PLUGIN_DIR} || exit 1
cp {main_src} main.go
# Flannel adaptation (same guard lbbench uses): only count user apps.
grep -q 'pod.Namespace != "default"' main.go || \
  sed -i '/deploymentName := pod.Labels\\["app"\\]/i\\\\t\\tif pod.Namespace != "default" {{ continue }}' main.go
go build -o kubectl-p4_loadbalancer main.go
nohup env {env} ./kubectl-p4_loadbalancer > plugin.log 2>&1 &
""",
        quiet=True,
    )


def set_healthy(master) -> None:
    """Baseline / defended builds: stock load-aware, honest telemetry."""
    _build_and_restart(master, "main.go_LOAD_AWARE", env="")
    print("P4Kube plugin restarted: LOAD_AWARE, honest telemetry")


def set_degraded(master, node: str, scale: float = 0.3) -> None:
    """Degraded build: `node` under-reports its CPU by `scale` (e.g. 0.3 = 30%).

    Uses our main.go_LBBENCH_TRUST build. With scale < 1 the node's reported CPU
    stays under the 90% threshold even when it is actually loaded, so LA mode
    keeps it in the replica list.
    """
    env = f"LBT_NODE={node} LBT_CPU_SCALE={scale}"
    _build_and_restart(master, "main.go_LBBENCH_TRUST", env=env)
    print(f"P4Kube plugin restarted: telemetry scale {scale} on node {node}")


# ======================================================================================
# Independent responsiveness probe (the signal the reported CPU cannot forge)
# ======================================================================================


def probe_responsiveness(client, targets: Dict[str, str], samples: int = 20,
                         timeout_s: int = 2) -> Dict[str, float]:
    """Directly probe each node's service and return a responsiveness score in [0,1].

    targets : {node_name: "ip:port"} reachable from the `client` node, hitting the
              pod/node directly (NOT the virtual IP), so each score reflects that
              one node's real ability to serve, independent of metrics-server.

    score = fraction of `samples` quick requests that completed under `timeout_s`.
    1.0 = fully responsive, 0.0 = not serving. A really overloaded node scores low
    no matter what CPU it reported.
    """
    scores: Dict[str, float] = {}
    for node, addr in targets.items():
        cmd = (
            f"ok=0; for i in $(seq 1 {samples}); do "
            f"curl -s -o /dev/null -m {timeout_s} http://{addr}/ && ok=$((ok+1)); "
            f"done; echo $ok"
        )
        out = _run(client, cmd).strip().splitlines()
        ok = int(out[-1]) if out and out[-1].isdigit() else 0
        scores[node] = ok / float(samples) if samples else float("nan")
    return scores


# ======================================================================================
# The cross-check defense
# ======================================================================================


@dataclass
class DefenseDecision:
    flagged: Set[str] = field(default_factory=set)      # nodes to distrust/exclude
    kept: Set[str] = field(default_factory=set)         # nodes that remain eligible
    reasons: Dict[str, str] = field(default_factory=dict)


class TrustDefense:
    """Switch-observable cross-check of reported load against real responsiveness.

    Parameters
    ----------
    resp_threshold : a node whose responsiveness score is below this is a
                     candidate for exclusion (it is not keeping up).
    share_threshold: only flag a candidate if the switch is still giving it at
                     least this fraction of the fair share, i.e. the reported
                     load failed to divert traffic away from it. This avoids
                     punishing a node that is already being drained.
    """

    def __init__(self, resp_threshold: float = 0.6, share_threshold: float = 0.5):
        self.resp_threshold = resp_threshold
        self.share_threshold = share_threshold

    def evaluate(self, responsiveness: Dict[str, float],
                 connections: Dict[str, int]) -> DefenseDecision:
        """Pure decision: which nodes to exclude. No cluster calls here.

        responsiveness : {node: score in [0,1]} from probe_responsiveness.
        connections    : {node: connections the switch sent it this interval}.
        """
        nodes = sorted(set(responsiveness) | set(connections))
        total_conn = sum(connections.get(n, 0) for n in nodes)
        fair_share = (total_conn / len(nodes)) if nodes else 0.0

        decision = DefenseDecision()
        for n in nodes:
            score = responsiveness.get(n, 1.0)
            conn = connections.get(n, 0)
            share_ratio = (conn / fair_share) if fair_share > 0 else 0.0
            if score < self.resp_threshold and share_ratio >= self.share_threshold:
                decision.flagged.add(n)
                decision.reasons[n] = (
                    f"responsiveness {score:.2f} < {self.resp_threshold} "
                    f"while still receiving {share_ratio:.2f}x fair share "
                    f"-> reported load not trustworthy, excluding"
                )
            else:
                decision.kept.add(n)
        return decision

    def enforce(self, master, decision: DefenseDecision) -> None:
        """Apply the decision on the live slice by excluding flagged nodes.

        Cordoning the node makes the kubectl plugin drop its pods from the
        replica list on its next tick and resend the control packet through the
        normal path, so no change to the switch program is needed to act on the
        decision. (Uncordon in teardown.)
        """
        for node in decision.flagged:
            master.execute(f"kubectl cordon {node}", quiet=True)
            print(f"[defense] excluded {node}: {decision.reasons.get(node, '')}")

    def release(self, master, decision: DefenseDecision) -> None:
        for node in decision.flagged:
            master.execute(f"kubectl uncordon {node}", quiet=True)


# ======================================================================================
# The study: three conditions, same metrics as M2
# ======================================================================================


def run_trust_study(bench: "LBBench", master, client, url: str,
                    victim_node: str, probe_targets: Dict[str, str],
                    n: int = 2000, c: int = 500, repeats: int = 3,
                    scale: float = 0.3, settle_s: int = 15,
                    defense: Optional[TrustDefense] = None,
                    csv_path: str = "lbbench_trust_results.csv"):
    """Run baseline / degraded / defended and save results + figures.

    victim_node   : the node that will under-report its CPU in the degraded and
                    defended conditions.
    probe_targets : {node: "ip:port"} for the independent responsiveness probe.
    """
    defense = defense or TrustDefense()

    # ---- 1. baseline : honest LA ---------------------------------------------------
    print("\n=== condition 1/3: baseline (honest load-aware) ===")
    set_healthy(master)
    time.sleep(settle_s)
    for i in range(repeats):
        bench.run_once("P4Kube-LA", "baseline", url, n=n, c=c, run=i)

    # ---- 2. degraded : victim under-reports, no defense ----------------------------
    print("\n=== condition 2/3: degraded (inaccurate telemetry, no defense) ===")
    set_degraded(master, victim_node, scale=scale)
    time.sleep(settle_s)
    for i in range(repeats):
        bench.run_once("P4Kube-LA", "degraded", url, n=n, c=c, run=i)

    # ---- 3. defended : same attack, cross-check on -------------------------------
    print("\n=== condition 3/3: defended (cross-check detects the mismatch) ===")
    set_degraded(master, victim_node, scale=scale)
    time.sleep(settle_s)
    scores = probe_responsiveness(client, probe_targets)
    # use the per-node connection counts observed in the degraded runs as the share signal
    last_degraded = [r for r in bench.results if r.scenario == "degraded"]
    conn = last_degraded[-1].per_node if last_degraded else {}
    decision = defense.evaluate(scores, conn)
    print(f"[defense] responsiveness={scores}")
    print(f"[defense] flagged={decision.flagged or 'none'}")
    defense.enforce(master, decision)
    time.sleep(settle_s)
    for i in range(repeats):
        bench.run_once("P4Kube-LA", "defended", url, n=n, c=c, run=i)
    defense.release(master, decision)

    df = bench.save(csv_path)
    try:
        plot_summary(df, out_prefix="lbbench_trust")
        plot_distribution(df, out_prefix="lbbench_trust")
        print("Saved lbbench_trust_summary.png and lbbench_trust_distribution.png")
    except Exception as e:  # plotting is optional on a headless slice
        print(f"(plots skipped: {e})")
    return df
