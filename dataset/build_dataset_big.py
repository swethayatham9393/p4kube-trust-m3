"""
build_dataset_big.py  —  Expanded dataset collection for the P4Kube trust study.

Goal: grow the dataset from a few hundred rows to a few thousand *diverse* rows in
about one cluster session, without hand-restarting the plugin for every data point.

Two ideas do the work:

  1. Measurement WINDOWS. After a node is stressed and the plugin is set, we run
     the load test several times back-to-back (`windows`), re-reading the true CPU
     each time. One expensive settle pays for several real measurements, so rows
     multiply ~`windows`x cheaply. Each window is one row per node.

  2. A FINE STRESS SWEEP. The adversary's true CPU is swept across many levels
     (50..100%) within a single plugin start. This needs no restart (stress-ng is
     driven by the collector), and it gives the label `truly_overloaded` a real
     gradient to learn from, with examples on both sides of the 90% line. It also
     sweeps the *reported* value, removing the artifact where every lie reported
     the same ~25%.

The plugin's own knobs (which node lies, by how much) are still set when you start
the plugin in the terminal, so lie-severity and attacker-identity variations are a
new plugin start each. The runbook in HOW_TO_EXPAND.md gives a ~1-hour sequence.

Output: dataset_big_pernode.csv / dataset_big_summary.csv  (new files; the
original dataset_ext_*.csv is untouched and the two are concatenated at analysis
time). Schema = the dataset_ext schema plus a `window` column.
"""

import os
import time

from build_dataset import (
    read_true_cpu, pod_ip_map, probe_responsiveness,
    start_stress, stop_stress, set_active_nodes, _append_csv,
)
from build_dataset_ext import BACKENDS, _start_forge, PERNODE_COLS as _EXT_COLS, SUMMARY_COLS

PERNODE_COLS = _EXT_COLS + ["window"]
BIG_SUMMARY_COLS = SUMMARY_COLS + ["window"]

# ----------------------------------------------------------------------------- one configuration, multi-window

def collect_big(sh, slice, master, client, bench, cfg, run_id,
                windows=4, settle_s=25, probe_samples=8):
    attack_type = cfg.get("attack_type", "baseline")
    backend = cfg.get("backend", "nginx")
    bk = BACKENDS[backend]
    adversaries = cfg.get("adversaries", [])
    cpu_scale = cfg.get("cpu_scale", 1.0)
    mem_scale = cfg.get("mem_scale", 1.0)
    cpu_set = cfg.get("cpu_set")
    mem_set = cfg.get("mem_set")
    stress_level = cfg.get("stress_level", 0)
    n_active = cfg.get("n_active", 10)
    n = cfg.get("n", 2000)
    c = cfg.get("c", 200)
    forge = cfg.get("forge")

    if cfg.get("scale_nodes"):
        set_active_nodes(sh, master, n_active, deploy=bk["deploy"])

    stressed = adversaries if stress_level > 0 else []
    for name in stressed:
        start_stress(slice.get_node(name), stress_level)
    if stressed:
        time.sleep(settle_s)

    ips = pod_ip_map(sh, master, selector=f"app={bk['app']}")
    nodes = sorted(ips.keys())

    # responsiveness probed once per run (stable within a run), reused across windows
    resp = {}
    for nd in nodes:
        resp[nd] = probe_responsiveness(sh, master, ips[nd], samples=probe_samples)

    if forge:
        forge = dict(forge)
        forge["seconds"] = windows * 10 + 10      # keep the flood alive across windows
        _start_forge(master, forge, bk["deploy"])
        time.sleep(2)

    all_rows, summaries = [], []
    for w in range(windows):
        true_cpu = read_true_cpu(sh, master)        # re-read each window
        r = bench.run_once("P4Kube-LA", attack_type, bk["url"], n=n, c=c, run=run_id * 100 + w)
        per_node = r.per_node
        total = sum(per_node.get(nd, 0) for nd in nodes)
        fair = (total / len(nodes)) if nodes else 0.0
        ts = int(time.time())

        for nd in nodes:
            rcpu, rmem = true_cpu.get(nd, (float("nan"), float("nan")))
            req = per_node.get(nd, 0)
            is_adv = 1 if nd in adversaries else 0
            if is_adv and cpu_set is not None:
                rep_cpu = cpu_set * 100.0
            else:
                rep_cpu = rcpu * (cpu_scale if is_adv else 1.0)
            if is_adv and mem_set is not None:
                rep_mem = mem_set * 100.0
            else:
                rep_mem = rmem * (mem_scale if is_adv else 1.0)
            succ, lat = resp[nd]
            all_rows.append({
                "run_id": run_id, "timestamp": ts, "attack_type": attack_type, "backend": backend,
                "cpu_scale": cpu_scale, "mem_scale": mem_scale, "n_active": n_active,
                "n_adversaries": len(adversaries), "stress_level": stress_level,
                "n_requests": n, "concurrency": c, "node": nd, "is_adversary": is_adv,
                "real_cpu": round(rcpu, 1), "real_mem": round(rmem, 1),
                "reported_cpu": round(rep_cpu, 1), "reported_mem": round(rep_mem, 1),
                "forged": 1 if forge else 0,
                "requests_served": req, "conn_share": round(req / fair, 3) if fair else 0,
                "resp_success": round(succ, 3),
                "resp_latency_ms": round(lat, 1) if lat == lat else "",
                "truly_overloaded": 1 if (rcpu == rcpu and rcpu > 90) else 0,
                "window": w,
            })
        a = r.ab
        summaries.append({
            "run_id": run_id, "timestamp": ts, "attack_type": attack_type, "backend": backend,
            "cpu_scale": cpu_scale, "mem_scale": mem_scale, "n_active": n_active,
            "n_adversaries": len(adversaries), "stress_level": stress_level,
            "n_requests": n, "concurrency": c, "jain_fairness": round(r.fairness_node["jain"], 4),
            "throughput_rps": round(a.get("rps", float("nan")), 1),
            "mean_latency_ms": round(a.get("mean_ms", float("nan")), 1),
            "p99_latency_ms": round(a.get("p99_ms", float("nan")), 1),
            "failed": int(a.get("failed", 0)), "total_served": total,
            "adversary_requests": sum(per_node.get(x, 0) for x in adversaries),
            "window": w,
        })

    for name in stressed:
        stop_stress(slice.get_node(name))
    return all_rows, summaries

# ----------------------------------------------------------------------------- sweep driver

def run_sweep_big(sh, slice, master, client, bench, grid, windows=4, out_dir=".", start_run_id=None):
    pernode_path = os.path.join(out_dir, "dataset_big_pernode.csv")
    summary_path = os.path.join(out_dir, "dataset_big_summary.csv")
    rid = start_run_id if start_run_id is not None else int(time.time()) % 100000
    total_rows = 0
    for i, cfg in enumerate(grid):
        run_id = rid + i
        try:
            rows, summaries = collect_big(sh, slice, master, client, bench, cfg, run_id, windows=windows)
            _append_csv(pernode_path, PERNODE_COLS, rows)
            _append_csv(summary_path, BIG_SUMMARY_COLS, summaries)
            total_rows += len(rows)
            adv = cfg.get("adversaries", [])
            print(f"[{i+1}/{len(grid)}] run {run_id}: {cfg.get('attack_type','baseline')} "
                  f"advs={adv} stress={cfg.get('stress_level',0)} load={cfg.get('n',2000)} "
                  f"x{windows} windows -> +{len(rows)} rows (total this sweep {total_rows})")
        except Exception as e:
            print(f"[{i+1}/{len(grid)}] run {run_id} FAILED: {e} (continuing)")
    print(f"\nWrote {pernode_path} and {summary_path}  (+{total_rows} rows)")

# ----------------------------------------------------------------------------- grid builder + presets

def sweep(adversaries=(), attack_type="under_report", cpu_scale=1.0, mem_scale=1.0,
          cpu_set=None, mem_set=None, stresses=(0,), loads=((2000, 200),),
          backend="nginx", forge=None, scale_nodes=False, n_active=10):
    """Build a grid: one cfg per (stress, load). `adversaries` are stressed at each level."""
    g = []
    for st in stresses:
        for (n, c) in loads:
            cfg = {"attack_type": attack_type, "adversaries": list(adversaries), "backend": backend,
                   "cpu_scale": cpu_scale, "mem_scale": mem_scale, "stress_level": st,
                   "n": n, "c": c, "n_active": n_active}
            if cpu_set is not None:
                cfg["cpu_set"] = cpu_set
            if mem_set is not None:
                cfg["mem_set"] = mem_set
            if forge is not None:
                cfg["forge"] = dict(forge)
            if scale_nodes:
                cfg["scale_nodes"] = True
            g.append(cfg)
    return g

# Fine stress gradient (both sides of the 90% line) — the core of the expansion.
STRESS_FINE = (50, 60, 70, 80, 85, 90, 93, 96, 100)
LOADS2 = ((2000, 200), (4000, 400))

# Presets, each matching one plugin start (see HOW_TO_EXPAND.md):
#   plugin: LBT_NODES=node9 LBT_CPU_SCALE=0.3
G_UNDER_09   = sweep(["node9"], "under_report", cpu_scale=0.3, stresses=STRESS_FINE, loads=LOADS2)
#   plugin: LBT_NODES=node3,node9 LBT_CPU_SCALE=0.3
G_COLLUDE    = sweep(["node3", "node9"], "collude", cpu_scale=0.3, stresses=STRESS_FINE, loads=LOADS2)
#   plugin: LBT_NODES=node9 LBT_CPU_SCALE=0.1   (a harder-to-spot, deeper lie)
G_UNDER_DEEP = sweep(["node9"], "under_report", cpu_scale=0.1, stresses=(90, 93, 96, 100), loads=LOADS2)
#   plugin: honest ./kubectl-p4_loadbalancer
G_BASELINE   = sweep([], "baseline", stresses=(0,), loads=((1000, 100), (2000, 200), (4000, 400)))
#   plugin: LBT_NODES=node9 LBT_CPU_SET=0.99
G_OVER       = sweep(["node9"], "over_report", cpu_set=0.99, stresses=(0,), loads=((1000, 100), (2000, 200), (4000, 400)))
#   plugin: LBT_NODES=node9 LBT_MEM_SET=0.99
G_MEMLIE     = sweep(["node9"], "mem_lie", mem_set=0.99, stresses=(0,), loads=((1000, 100), (2000, 200), (4000, 400)))
