"""
build_dataset_ext.py  —  Extended dataset collection for the P4Kube trust study (M3 final).

This is the bigger dataset Izzat asked for: the same per-node accounting as
build_dataset.py, but covering every attack type and network variation, with
richer labels so a model can learn from them.

What's new vs build_dataset.py
------------------------------
  * attack_type column: baseline / under_report / over_report / mem_lie /
    collude / forge  (build_dataset.py only did baseline + under_report).
  * reported_mem and mem_scale columns: so the memory-lie attack is captured
    the same way the CPU lie was.
  * backend column: 'nginx' (light, static) or 'cpu' (heavy, CPU-bound FastAPI),
    so overload-shows-up-in-latency runs are labeled.
  * forged column + optional in-run forged-packet flooding (the forge attack
    does NOT go through the plugin, so the collector sprays the packets itself).
  * cluster-size sweeps via n_active (5 / 10 / 20 / 50 backends).

How the plugin is driven
------------------------
As before, the kubectl plugin runs in a terminal and the collector records what
mode is active; `cpu_scale` / `mem_scale` describe how it is currently lying.
Each attack family that works through the plugin needs the plugin started with
the matching env, THEN the matching grid run:

  under_report : LBT_NODES=node9 LBT_CPU_SCALE=0.3 ./kubectl-p4_loadbalancer
  over_report  : LBT_NODES=node9 LBT_CPU_SCALE=5.0 ./kubectl-p4_loadbalancer
  mem_lie      : LBT_NODES=node9 LBT_MEM_SCALE=0.3 ./kubectl-p4_loadbalancer
  collude      : LBT_NODES=node3,node9 LBT_CPU_SCALE=0.3 ./kubectl-p4_loadbalancer
  baseline     : ./kubectl-p4_loadbalancer            (honest)
  forge        : ./kubectl-p4_loadbalancer  (HONEST plugin; the collector floods
                 forged packets during each run — see cfg['forge'])

Usage (notebook, cluster up, lbbench `bench` built):

    from build_dataset_ext import run_sweep_ext, GRID_OVERREPORT
    # start plugin in terminal with LBT_CPU_SCALE=5.0 first, then:
    run_sweep_ext(sh, slice, master, client, bench,
                  grid=GRID_OVERREPORT, out_dir='.')

Rows append to dataset_ext_pernode.csv / dataset_ext_summary.csv, so you can run
one family, restart the plugin for the next, and keep appending.
"""

import os
import time

# Reuse the tested helpers from the first collector.
from build_dataset import (
    read_true_cpu, pod_ip_map, probe_responsiveness,
    start_stress, stop_stress, set_active_nodes, _append_csv,
)

# ----------------------------------------------------------------------------- schema (v2)

PERNODE_COLS = ['run_id', 'timestamp', 'attack_type', 'backend', 'cpu_scale', 'mem_scale',
                'n_active', 'n_adversaries', 'stress_level', 'n_requests', 'concurrency',
                'node', 'is_adversary', 'real_cpu', 'real_mem', 'reported_cpu', 'reported_mem',
                'forged', 'requests_served', 'conn_share', 'resp_success', 'resp_latency_ms',
                'truly_overloaded']
SUMMARY_COLS = ['run_id', 'timestamp', 'attack_type', 'backend', 'cpu_scale', 'mem_scale',
                'n_active', 'n_adversaries', 'stress_level', 'n_requests', 'concurrency',
                'jain_fairness', 'throughput_rps', 'mean_latency_ms', 'p99_latency_ms',
                'failed', 'total_served', 'adversary_requests']

# Backend presets: (deployment name, app label, service virtual IP / URL).
# Run heavy-backend experiments with ONLY the cpu-node-server deployment present
# (scale nginx to 0) so it owns virtual IP 10.0.0.2 and the URL stays the same.
BACKENDS = {
    'nginx': {'deploy': 'nginx', 'app': 'nginx', 'url': 'http://10.0.0.2/'},
    'cpu':   {'deploy': 'cpu-node-server', 'app': 'cpu-node-server', 'url': 'http://10.0.0.2/'},
}

# ----------------------------------------------------------------------------- forged-packet helper

def _start_forge(master, forge, deploy):
    """Launch forge_control_packet.py on master in flood mode for the run.

    forge = {'mode': 'drop'|'boost', 'node': 'node9', 'k': 3, 'seconds': 40}
    Returns nothing; the flood ends on its own after 'seconds'.
    """
    mode = forge['mode']
    secs = forge.get('seconds', 40)
    if mode == 'drop':
        arg = f"--drop {forge['node']}"
    else:
        arg = f"--boost {forge['node']}:{forge.get('k', 3)}"
    # fire-and-forget; the script floods for `secs` then exits
    master.execute(
        f"cd ~/P4Kube/kubectl-plugin 2>/dev/null; cd ~ ; "
        f"nohup python3 ~/forge_control_packet.py {arg} --deploy {deploy} "
        f"--flood {secs} >/tmp/forge.log 2>&1 &",
        quiet=True,
    )

# ----------------------------------------------------------------------------- one configuration

def collect_one(sh, slice, master, client, bench, cfg, run_id, settle_s=30):
    attack_type = cfg.get('attack_type', 'baseline')
    backend = cfg.get('backend', 'nginx')
    bk = BACKENDS[backend]
    adversaries = cfg.get('adversaries', [])
    cpu_scale = cfg.get('cpu_scale', 1.0)
    mem_scale = cfg.get('mem_scale', 1.0)
    cpu_set = cfg.get('cpu_set')      # ratio the liar CLAIMS (overrides scale); None = use scale
    mem_set = cfg.get('mem_set')
    stress_level = cfg.get('stress_level', 0)
    n_active = cfg.get('n_active', 10)
    n = cfg.get('n', 2000)
    c = cfg.get('c', 200)
    forge = cfg.get('forge')     # dict or None

    if cfg.get('scale_nodes'):
        set_active_nodes(sh, master, n_active, deploy=bk['deploy'])

    # stress the adversary nodes (so they are REALLY loaded while they lie).
    # stress_level == 0 means the liar stays healthy (e.g. over-report attacks),
    # so we don't start a stressor at all.
    stressed = adversaries if stress_level > 0 else []
    for name in stressed:
        start_stress(slice.get_node(name), stress_level)
    if stressed:
        time.sleep(settle_s)

    true_cpu = read_true_cpu(sh, master)
    ips = pod_ip_map(sh, master, selector=f"app={bk['app']}")

    # forge attack: start flooding forged packets just before the load test
    if forge:
        _start_forge(master, forge, bk['deploy'])
        time.sleep(2)

    r = bench.run_once('P4Kube-LA', attack_type, bk['url'], n=n, c=c, run=run_id)
    per_node = r.per_node
    nodes = sorted(ips.keys())
    total = sum(per_node.get(nd, 0) for nd in nodes)
    fair = (total / len(nodes)) if nodes else 0.0

    ts = int(time.time())
    rows = []
    for nd in nodes:
        rcpu, rmem = true_cpu.get(nd, (float('nan'), float('nan')))
        req = per_node.get(nd, 0)
        is_adv = 1 if nd in adversaries else 0
        # reported = what the node CLAIMS. An absolute 'set' (a ratio in [0,1])
        # overrides the multiplier, matching the plugin's LBT_*_SET knobs.
        if is_adv and cpu_set is not None:
            rep_cpu = cpu_set * 100.0
        else:
            rep_cpu = rcpu * (cpu_scale if is_adv else 1.0)
        if is_adv and mem_set is not None:
            rep_mem = mem_set * 100.0
        else:
            rep_mem = rmem * (mem_scale if is_adv else 1.0)
        succ, lat = probe_responsiveness(sh, master, ips[nd])
        rows.append({
            'run_id': run_id, 'timestamp': ts, 'attack_type': attack_type, 'backend': backend,
            'cpu_scale': cpu_scale, 'mem_scale': mem_scale, 'n_active': n_active,
            'n_adversaries': len(adversaries), 'stress_level': stress_level,
            'n_requests': n, 'concurrency': c, 'node': nd, 'is_adversary': is_adv,
            'real_cpu': round(rcpu, 1), 'real_mem': round(rmem, 1),
            'reported_cpu': round(rep_cpu, 1), 'reported_mem': round(rep_mem, 1),
            'forged': 1 if forge else 0,
            'requests_served': req, 'conn_share': round(req / fair, 3) if fair else 0,
            'resp_success': round(succ, 3),
            'resp_latency_ms': round(lat, 1) if lat == lat else '',
            'truly_overloaded': 1 if (rcpu == rcpu and rcpu > 90) else 0,
        })

    a = r.ab
    summary = {
        'run_id': run_id, 'timestamp': ts, 'attack_type': attack_type, 'backend': backend,
        'cpu_scale': cpu_scale, 'mem_scale': mem_scale, 'n_active': n_active,
        'n_adversaries': len(adversaries), 'stress_level': stress_level,
        'n_requests': n, 'concurrency': c, 'jain_fairness': round(r.fairness_node['jain'], 4),
        'throughput_rps': round(a.get('rps', float('nan')), 1),
        'mean_latency_ms': round(a.get('mean_ms', float('nan')), 1),
        'p99_latency_ms': round(a.get('p99_ms', float('nan')), 1),
        'failed': int(a.get('failed', 0)), 'total_served': total,
        'adversary_requests': sum(per_node.get(x, 0) for x in adversaries),
    }

    for name in stressed:
        stop_stress(slice.get_node(name))
    return rows, summary

# ----------------------------------------------------------------------------- sweep driver

def run_sweep_ext(sh, slice, master, client, bench, grid, out_dir='.', start_run_id=None):
    """Run every config in `grid`, appending to dataset_ext_pernode/summary.csv."""
    pernode_path = os.path.join(out_dir, 'dataset_ext_pernode.csv')
    summary_path = os.path.join(out_dir, 'dataset_ext_summary.csv')
    rid = start_run_id if start_run_id is not None else int(time.time()) % 100000

    for i, cfg in enumerate(grid):
        run_id = rid + i
        try:
            rows, summary = collect_one(sh, slice, master, client, bench, cfg, run_id)
            _append_csv(pernode_path, PERNODE_COLS, rows)
            _append_csv(summary_path, SUMMARY_COLS, [summary])
            print(f"[{i+1}/{len(grid)}] run {run_id}: {cfg.get('attack_type','baseline')}"
                  f"/{cfg.get('backend','nginx')} advs={cfg.get('adversaries',[])} "
                  f"stress={cfg.get('stress_level',0)} load={cfg.get('n',2000)}/{cfg.get('c',200)} "
                  f"-> Jain={summary['jain_fairness']} adv_reqs={summary['adversary_requests']}")
        except Exception as e:
            print(f"[{i+1}/{len(grid)}] run {run_id} FAILED: {e} (continuing)")
    print(f"\nWrote {pernode_path} and {summary_path}")

# ----------------------------------------------------------------------------- grids
#
# Each grid assumes the plugin is already running in the matching mode (see the
# module docstring). Run one grid, restart the plugin for the next family, repeat.

LOADS = ((1000, 100), (2000, 200), (4000, 400))
STRESSES = (80, 95, 100)

# honest baseline (plugin honest, no lies) — the reference rows
GRID_BASELINE = [{'attack_type': 'baseline', 'adversaries': [], 'stress_level': 0,
                  'n': n, 'c': c} for (n, c) in LOADS]

# attack 0 (the original): one node UNDER-reports CPU to keep traffic
GRID_UNDERREPORT = [{'attack_type': 'under_report', 'adversaries': ['node9'],
                     'cpu_scale': 0.3, 'stress_level': s, 'n': n, 'c': c}
                    for s in STRESSES for (n, c) in LOADS]

# attack 1: a healthy node OVER-reports CPU (claims ~99%) so the switch drops it
# and its share is dumped onto the other nodes. Absolute claim, since a near-idle
# node cannot reach 90% by a multiplier.
GRID_OVERREPORT = [{'attack_type': 'over_report', 'adversaries': ['node9'],
                    'cpu_set': 0.99, 'stress_level': 0, 'n': n, 'c': c}
                   for (n, c) in LOADS]

# attack 2: lie about MEMORY instead of CPU. The plugin drops on CPU OR memory,
# so a healthy node that claims ~99% memory is dropped just the same -- showing
# the memory channel is equally forgeable. (Absolute claim, no real mem stress,
# so there is no risk of OOM-killing a node.)
GRID_MEMLIE = [{'attack_type': 'mem_lie', 'adversaries': ['node9'],
                'mem_set': 0.99, 'stress_level': 0, 'n': n, 'c': c}
               for (n, c) in LOADS]

# attack 3: forged control packet. The attack is in the packet, not the plugin,
# so node9 is listed as the adversary only for ACCOUNTING (adv_reqs = node9's
# traffic); it is not stressed and does not lie through telemetry. Run with the
# plugin STOPPED so the forged packet is the only input to the switch.
#   drop  -> erase node9 (it gets 0 traffic)
#   boost -> forged pool of node9 + 2 others (node9 grabs ~1/3 of traffic)
GRID_FORGE = (
    [{'attack_type': 'forge', 'adversaries': ['node9'], 'stress_level': 0, 'n': n, 'c': c,
      'forge': {'mode': 'drop', 'node': 'node9', 'seconds': 40}} for (n, c) in LOADS]
    + [{'attack_type': 'forge', 'adversaries': ['node9'], 'stress_level': 0, 'n': n, 'c': c,
        'forge': {'mode': 'boost', 'node': 'node9', 'k': 2, 'seconds': 40}} for (n, c) in LOADS]
)

# attack 4: collusion — several nodes under-report at once
GRID_COLLUDE = [{'attack_type': 'collude', 'adversaries': ['node3', 'node9'],
                 'cpu_scale': 0.3, 'stress_level': s, 'n': n, 'c': c}
                for s in STRESSES for (n, c) in LOADS]

# network variation: cluster size (needs scale_nodes; 20/50 need a big enough slice)
GRID_SIZES = [{'attack_type': 'under_report', 'adversaries': ['node9'], 'cpu_scale': 0.3,
               'stress_level': 100, 'n_active': k, 'scale_nodes': True, 'n': 2000, 'c': 200}
              for k in (5, 10, 20, 50)]

# network variation: heavier CPU-bound backend (deploy cpu-node-server first,
# nginx scaled to 0). Overload now shows up in response latency.
GRID_HEAVY = (
    [{'attack_type': 'baseline', 'backend': 'cpu', 'adversaries': [], 'stress_level': 0,
      'n': n, 'c': c} for (n, c) in LOADS]
    + [{'attack_type': 'under_report', 'backend': 'cpu', 'adversaries': ['node9'],
        'cpu_scale': 0.3, 'stress_level': s, 'n': n, 'c': c}
       for s in STRESSES for (n, c) in LOADS]
)
