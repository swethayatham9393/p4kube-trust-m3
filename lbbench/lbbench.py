"""
lbbench.py - Fair-comparison benchmark harness for Kubernetes load balancers on FABRIC
=======================================================================================

Contribution for CN Project Milestone 2 (P4Kube).

The original P4Kube notebook runs ApacheBench once and prints the raw text. That tells
you throughput and latency, but not *where* the requests went. This module adds:

  1. Per-pod / per-node request accounting
     It counts how many requests each Nginx pod actually served by reading the pod's
     access log before and after a run. It works with any load balancer: P4Kube LA,
     P4Kube NO_LA, NodePort, MetalLB or Cilium.
  2. Load-balancing fairness metrics
     Jain's fairness index, max/mean imbalance ratio and coefficient of variation.
  3. Automated scenario matrix with repetitions
     For example, mode in {LA, NO_LA} x stress in {off, on} x 3 runs, saved to CSV.
  4. Structured parsing of ApacheBench output
     Requests/sec, mean latency, p50/p90/p99, failures.
  5. Plots for the report
     Throughput, tail latency and per-node distribution, comparable across tools.

It only needs FABlib node objects (anything with `.execute(cmd, quiet=True)` that
returns `(stdout, stderr)`). Nothing on the cluster has to be changed.
"""

from __future__ import annotations

import json
import re
import statistics
import time
from dataclasses import dataclass, field, asdict
from typing import Callable, Dict, List, Optional

# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------


def _run(node, cmd: str) -> str:
    """Run a command on a FABlib node and return stdout as text."""
    out = node.execute(cmd, quiet=True)
    if isinstance(out, tuple):
        out = out[0]
    return out or ""


def parse_ab(text: str) -> Dict[str, float]:
    """Parse ApacheBench (ab 2.3) output into a dict of numbers."""
    pats = {
        "complete": r"Complete requests:\s+(\d+)",
        "failed": r"Failed requests:\s+(\d+)",
        "time_taken_s": r"Time taken for tests:\s+([\d.]+)",
        "rps": r"Requests per second:\s+([\d.]+)",
        "mean_ms": r"Time per request:\s+([\d.]+) \[ms\] \(mean\)",
        "mean_concurrent_ms": r"Time per request:\s+([\d.]+) \[ms\] \(mean, across",
        "transfer_kbps": r"Transfer rate:\s+([\d.]+)",
    }
    res: Dict[str, float] = {}
    for k, p in pats.items():
        m = re.search(p, text)
        res[k] = float(m.group(1)) if m else float("nan")
    for pct in (50, 90, 95, 99, 100):
        m = re.search(rf"^\s*{pct}%\s+(\d+)", text, re.M)
        res[f"p{pct}_ms"] = float(m.group(1)) if m else float("nan")
    return res


def jain_index(xs: List[float]) -> float:
    """Jain's fairness index: 1.0 = perfectly even, 1/n = everything on one server."""
    xs = [float(x) for x in xs]
    if not xs or sum(xs) == 0:
        return float("nan")
    return (sum(xs) ** 2) / (len(xs) * sum(x * x for x in xs))


def imbalance(xs: List[float]) -> Dict[str, float]:
    xs = [float(x) for x in xs]
    if not xs or sum(xs) == 0:
        return {"jain": float("nan"), "max_over_mean": float("nan"), "cov": float("nan")}
    mean = statistics.mean(xs)
    sd = statistics.pstdev(xs)
    return {"jain": jain_index(xs), "max_over_mean": max(xs) / mean, "cov": sd / mean}


# --------------------------------------------------------------------------------------
# Cluster accounting
# --------------------------------------------------------------------------------------


@dataclass
class RunResult:
    tool: str
    scenario: str
    run: int
    n: int
    c: int
    ab: Dict[str, float]
    per_pod: Dict[str, int]
    per_node: Dict[str, int]
    fairness_pod: Dict[str, float]
    fairness_node: Dict[str, float]
    timestamp: float = field(default_factory=time.time)

    def flat(self) -> Dict:
        row = {"tool": self.tool, "scenario": self.scenario, "run": self.run,
               "n": self.n, "c": self.c, "timestamp": self.timestamp}
        row.update(self.ab)
        row.update({f"pod_{k}": v for k, v in self.fairness_pod.items()})
        row.update({f"node_{k}": v for k, v in self.fairness_node.items()})
        row["per_node_json"] = json.dumps(self.per_node, sort_keys=True)
        row["per_pod_json"] = json.dumps(self.per_pod, sort_keys=True)
        return row


class LBBench:
    """
    Parameters
    ----------
    client      : FABlib node that runs ApacheBench.
    kube_node   : FABlib node where `kubectl` works (P4Kube: 'master').
    deployment  : Name of the Nginx deployment to watch (P4Kube: 'nginx').
    kubectl     : Command used for kubectl, e.g. 'kubectl' or 'sudo k3s kubectl'.
    match       : Text that identifies benchmark requests in the Nginx access log.
                  ApacheBench sends the User-Agent 'ApacheBench/2.3'.
    """

    def __init__(self, client, kube_node, deployment: str = "nginx",
                 namespace: str = "default", kubectl: str = "kubectl",
                 match: str = "ApacheBench"):
        self.client = client
        self.kube = kube_node
        self.deployment = deployment
        self.ns = namespace
        self.kubectl = kubectl
        self.match = match
        self.results: List[RunResult] = []
        self._selector: Optional[str] = None

    # ---- discovery ---------------------------------------------------------------
    def selector(self) -> str:
        """Build the label selector from the deployment's matchLabels."""
        if self._selector:
            return self._selector
        out = _run(self.kube, f"{self.kubectl} -n {self.ns} get deploy {self.deployment} "
                              f"-o jsonpath='{{.spec.selector.matchLabels}}'")
        labels = json.loads(out.strip() or "{}")
        if not labels:
            raise RuntimeError(f"Could not read labels of deployment '{self.deployment}': {out!r}")
        self._selector = ",".join(f"{k}={v}" for k, v in labels.items())
        return self._selector

    def pod_counts(self) -> Dict[str, Dict]:
        """Return {pod: {'node': nodeName, 'count': N}} with one remote call."""
        sel = self.selector()
        k = self.kubectl
        script = (
            f"for p in $({k} -n {self.ns} get pods -l '{sel}' "
            f"--field-selector=status.phase=Running -o name); do "
            f"n=$({k} -n {self.ns} get $p -o jsonpath='{{.spec.nodeName}}'); "
            f"c=$({k} -n {self.ns} logs $p --all-containers 2>/dev/null | grep -c '{self.match}'); "
            f"echo \"$p $n $c\"; done"
        )
        res = {}
        for line in _run(self.kube, script).splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[2].isdigit():
                res[parts[0].replace("pod/", "")] = {"node": parts[1], "count": int(parts[2])}
        return res

    # ---- one run -----------------------------------------------------------------
    def run_once(self, tool: str, scenario: str, url: str, n: int = 1000, c: int = 500,
                 timeout: int = 300, run: int = 0, verbose: bool = True) -> RunResult:
        before = self.pod_counts()
        ab_txt = _run(self.client, f"ab -n {n} -c {c} -s {timeout} -l -r {url} 2>&1")
        time.sleep(2)  # let Nginx flush its access log
        after = self.pod_counts()

        per_pod, per_node = {}, {}
        for pod, info in after.items():
            delta = info["count"] - before.get(pod, {"count": 0})["count"]
            delta = max(delta, 0)
            per_pod[pod] = delta
            per_node[info["node"]] = per_node.get(info["node"], 0) + delta

        r = RunResult(tool=tool, scenario=scenario, run=run, n=n, c=c,
                      ab=parse_ab(ab_txt), per_pod=per_pod, per_node=per_node,
                      fairness_pod=imbalance(list(per_pod.values())),
                      fairness_node=imbalance(list(per_node.values())))
        self.results.append(r)
        if verbose:
            a = r.ab
            print(f"[{tool} | {scenario} | run {run}] rps={a['rps']:.1f}  mean={a['mean_ms']:.1f}ms  "
                  f"p99={a['p99_ms']:.0f}ms  failed={a['failed']:.0f}  "
                  f"Jain(node)={r.fairness_node['jain']:.3f}  counted={sum(per_pod.values())}/{n}")
        return r

    # ---- scenario matrix ---------------------------------------------------------
    def run_matrix(self, tool: str, url: str, scenarios: Dict[str, Optional[Callable]],
                   n: int = 1000, c: int = 500, repeats: int = 3, timeout: int = 300,
                   teardown: Optional[Callable] = None, settle_s: int = 10):
        """
        scenarios: {'LA': setup_fn, 'NO_LA': setup_fn, ...}. Each setup_fn runs before the
                   scenario's repetitions, e.g. switch P4Kube mode or start CPU stress.
        teardown : runs after every scenario, e.g. stop stress-ng.
        """
        for name, setup in scenarios.items():
            print(f"\n=== {tool}: scenario {name} ===")
            if setup:
                setup()
                time.sleep(settle_s)
            for i in range(repeats):
                self.run_once(tool, name, url, n=n, c=c, timeout=timeout, run=i)
            if teardown:
                teardown()

    # ---- export ------------------------------------------------------------------
    def dataframe(self):
        import pandas as pd
        return pd.DataFrame([r.flat() for r in self.results])

    def save(self, path: str = "lbbench_results.csv"):
        df = self.dataframe()
        df.to_csv(path, index=False)
        print(f"Saved {len(df)} runs to {path}")
        return df


# --------------------------------------------------------------------------------------
# P4Kube-specific helpers (same commands as the original P4Kube notebook)
# --------------------------------------------------------------------------------------


def p4kube_set_mode(master, mode: str = "LA"):
    """Switch the P4Kube kubectl plugin between load-aware (LA) and NO_LA."""
    s = "LOAD_AWARE" if mode == "LA" else "NO_LOAD_AWARE"
    master.execute(f"""
pkill -f kubectl-p4_loadbalancer
export PATH="/home/ubuntu/P4Kube/kubectl-plugin:/usr/local/go/bin:$PATH"
cd /home/ubuntu/P4Kube/kubectl-plugin || exit 1
cp main.go_{s} main.go
# Flannel adaptation: only count user apps (Flannel's own pods also carry an 'app' label)
grep -q 'pod.Namespace != "default"' main.go || sed -i '/deploymentName := pod.Labels\\["app"\\]/i\\\\t\\tif pod.Namespace != "default" {{ continue }}' main.go
go build -o kubectl-p4_loadbalancer main.go
nohup ./kubectl-p4_loadbalancer > plugin.log 2>&1 &
""", quiet=True)
    print(f"P4Kube plugin restarted in {mode} mode")


def start_stress(worker_nodes, script_name: str = "cpu_load_test_1_node.sh"):
    for w in worker_nodes:
        w.execute(f'if [ -f ./{script_name} ]; then nohup bash -c "bash ./{script_name} $HOSTNAME" > cpu.log 2>&1 & '
                  f'else nohup stress-ng --cpu 0 --cpu-load 90 --timeout 3600 > cpu.log 2>&1 & fi', quiet=True)
    print(f"CPU stress started on {len(worker_nodes)} workers ({script_name})")


def stop_stress(worker_nodes, script_name: str = "cpu_load_test_1_node.sh"):
    for w in worker_nodes:
        w.execute(f"pkill -f {script_name}; sudo pkill stress-ng", quiet=True)
    print("CPU stress stopped")


# --------------------------------------------------------------------------------------
# Plotting
# --------------------------------------------------------------------------------------


def plot_summary(df, out_prefix: str = "lbbench"):
    """Bar charts of throughput, p99 latency and node fairness (mean +/- std over runs)."""
    import matplotlib.pyplot as plt

    df = df.copy()
    df["config"] = df["tool"] + "\n" + df["scenario"]
    g = df.groupby("config", sort=False)
    metrics = [("rps", "Requests / second (higher is better)"),
               ("p99_ms", "p99 latency, ms (lower is better)"),
               ("node_jain", "Jain fairness across nodes (1.0 = even)")]
    fig, axes = plt.subplots(1, 3, figsize=(15, 4.5))
    for ax, (col, title) in zip(axes, metrics):
        m, s = g[col].mean(), g[col].std().fillna(0)
        ax.bar(range(len(m)), m.values, yerr=s.values, capsize=4, color="#3b6ea5")
        ax.set_xticks(range(len(m)))
        ax.set_xticklabels(m.index, fontsize=8)
        ax.set_title(title, fontsize=10)
        ax.grid(axis="y", alpha=.3)
        if col == "node_jain":
            ax.set_ylim(0, 1.05)
    fig.tight_layout()
    fig.savefig(f"{out_prefix}_summary.png", dpi=150)
    return fig


def plot_distribution(df, out_prefix: str = "lbbench"):
    """Requests served per worker node for each tool/scenario (averaged over runs)."""
    import matplotlib.pyplot as plt

    df = df.copy()
    df["config"] = df["tool"] + " | " + df["scenario"]
    configs = list(dict.fromkeys(df["config"]))
    fig, axes = plt.subplots(len(configs), 1, figsize=(10, 2.4 * len(configs)), squeeze=False)
    for ax, cfg in zip(axes[:, 0], configs):
        rows = df[df["config"] == cfg]["per_node_json"].map(json.loads)
        nodes = sorted({k for r in rows for k in r})
        avg = [statistics.mean(r.get(nd, 0) for r in rows) for nd in nodes]
        ax.bar(nodes, avg, color="#5b8c5a")
        ax.axhline(statistics.mean(avg) if avg else 0, ls="--", c="gray", lw=1)
        ax.set_title(cfg, fontsize=10, loc="left")
        ax.set_ylabel("requests")
        ax.tick_params(axis="x", labelsize=8)
    fig.tight_layout()
    fig.savefig(f"{out_prefix}_distribution.png", dpi=150)
    return fig
