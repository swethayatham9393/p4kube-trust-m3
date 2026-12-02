"""
collector.py  —  dataset collection for the clean-room trust study.

For each run it records, per node, what an observer can SEE (requests served,
share, direct-probe success/latency) alongside the ground truth (true CPU/mem,
whether it is truly overloaded) and the fakeable reported load. One row per node
per run; append-only CSV so a hiccup never loses finished runs.

Backend-agnostic: traffic is attributed by the response body (loadgen.py), and
overload is read from the metrics service (ground truth), never from the node's
own claim.
"""
import csv
import json
import os
from typing import Callable, Dict, List, Tuple

COLS = [
    "run_id", "attack_type", "backend", "defense", "stress_level",
    "n_requests", "concurrency", "node", "is_adversary",
    "real_cpu", "real_mem", "reported_cpu", "reported_mem",
    "requests_served", "conn_share", "resp_success", "resp_latency_ms",
    "truly_overloaded",
    # experiment inputs (for the ML dataset); blank in older files
    "rep", "lie_strength", "n_adversaries", "probe_parallel",
]


def run_load(run_client: Callable[[str], str], url: str, n: int, c: int,
             remote_path: str = "loadgen.py") -> dict:
    """Run loadgen.py on the client node and parse its JSON summary."""
    out = run_client(f"python3 {remote_path} {url} {n} {c}")
    for line in reversed(out.strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    return {"per_node": {}, "total_ok": 0, "failed": n, "mean_ms": None, "p99_ms": None}


def probe_node(run_node: Callable[[str], str], node_ip: str, port: int,
               samples: int = 12, timeout_s: int = 3, parallel: int = 1) -> Tuple[float, float]:
    """Direct probe of one node's backend: (success_rate, avg_latency_ms).

    `run_node` runs the command ON the probed node itself (its own data-plane
    IP:NodePort), so the switch is not in the path. `parallel` requests are kept
    in flight at once: a burst like real traffic, so an overloaded node falls
    behind (a one-at-a-time probe still got CPU on a stressed node in the Dec 1
    sweep and hid the overload). Failed/timed-out requests count against success.
    """
    cmd = (
        f"seq 1 {samples} | xargs -P {parallel} -I{{}} "
        f"curl -s -o /dev/null -m {timeout_s} -w '%{{http_code}} %{{time_total}}\\n' "
        f"http://{node_ip}:{port}/ 2>/dev/null "
        f"| awk '$1==200{{ok++; t+=$2}} END{{printf \"%d %f\\n\", ok, t}}'"
    )
    out = run_node(cmd).strip().splitlines()
    try:
        ok_s, tot_s = out[-1].split()
        ok, tot = int(ok_s), float(tot_s)
    except Exception:
        ok, tot = 0, 0.0
    succ = ok / samples if samples else float("nan")
    avg_ms = (tot / ok * 1000.0) if ok else float("nan")
    return round(succ, 3), round(avg_ms, 1)


def build_rows(run_id, attack_type, backend, defense, stress_level, n, c,
               true_load: Dict[str, Tuple[float, float]],
               reported: Dict[str, Tuple[float, float]],
               adversaries: List[str], load_summary: dict,
               probes: Dict[str, Tuple[float, float]],
               cpu_thr: float = 90.0, extra: dict = None) -> List[dict]:
    per_node = load_summary.get("per_node", {})
    nodes = sorted(true_load.keys())
    total = sum(per_node.get(n_, 0) for n_ in nodes)
    fair = (total / len(nodes)) if nodes else 0.0
    rows = []
    for nd in nodes:
        tcpu, tmem = true_load.get(nd, (float("nan"), float("nan")))
        rcpu, rmem = reported.get(nd, (tcpu, tmem))
        req = per_node.get(nd, 0)
        succ, lat = probes.get(nd, (float("nan"), float("nan")))
        rows.append({
            "run_id": run_id, "attack_type": attack_type, "backend": backend,
            "defense": defense, "stress_level": stress_level,
            "n_requests": n, "concurrency": c, "node": nd,
            "is_adversary": 1 if nd in adversaries else 0,
            "real_cpu": round(tcpu, 1), "real_mem": round(tmem, 1),
            "reported_cpu": round(rcpu, 1), "reported_mem": round(rmem, 1),
            "requests_served": req,
            "conn_share": round(req / fair, 3) if fair else 0,
            "resp_success": succ,
            "resp_latency_ms": lat if lat == lat else "",
            "truly_overloaded": 1 if (tcpu == tcpu and tcpu > cpu_thr) else 0,
            **(extra or {}),
        })
    return rows


def append_csv(path: str, rows: List[dict]) -> None:
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLS, restval="")
        if new:
            w.writeheader()
        for r in rows:
            w.writerow(r)
