"""
build_dataset.py  —  Dataset collection for the P4Kube trust study (M3).

Purpose
-------
Turn the trust experiments into a labeled dataset. For each node in each run we
record what the switch can *observe* (how much traffic the node got, its share
of the fair load, how responsive it is to a direct probe) together with the
ground-truth label (is the node *truly* overloaded). The reported CPU — the
value an attacker can fake — is recorded too, so the data shows exactly where
self-reported load diverges from reality.

This is the training data for the thesis idea: a model that predicts node
overload from signals the switch sees, instead of trusting the self-report.

Two tables are written, incrementally (so a cluster hiccup never loses what was
already collected):

  dataset_pernode.csv   one row per node per run  (the ML table)
  dataset_summary.csv   one row per run           (the analysis table)

It reuses the M2 lbbench harness and the notebook's `sh`, node handles and bench.

Usage (in the notebook, after the cluster is up and lbbench `bench` exists):

    from build_dataset import run_sweep, GRID_SMALL, GRID_FULL
    run_sweep(sh, slice, master, client, bench,
              grid=GRID_SMALL, cpu_scale=0.3, out_dir='.')

`cpu_scale` is whatever the plugin in the terminal is currently running with
(1.0 = honest). To cover several scales, restart the plugin with a new scale and
call run_sweep again — rows append to the same files.
"""

import csv, json, os, time

# ----------------------------------------------------------------------------- parsing helpers

def read_true_cpu(sh, master):
    """Ground-truth per-node CPU/mem from the cluster metrics (NOT via the plugin)."""
    out = sh(master, 'kubectl top nodes --no-headers 2>/dev/null')
    res = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 5:
            try:
                res[p[0]] = (float(p[2].rstrip('%')), float(p[4].rstrip('%')))
            except ValueError:
                pass
    return res

def pod_ip_map(sh, master, selector='app=nginx', ns='default'):
    """{node_name: pod_ip} for the backend pods."""
    out = sh(master, f"kubectl -n {ns} get pods -l {selector} -o "
                     "jsonpath='{range .items[*]}{.spec.nodeName}{\" \"}{.status.podIP}{\"\\n\"}{end}' 2>/dev/null")
    m = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) == 2 and p[1]:
            m[p[0]] = p[1]
    return m

def probe_responsiveness(sh, master, node_ip, samples=15, timeout_s=2):
    """Direct probe of one backend: (success_rate in [0,1], avg_latency_ms over successes)."""
    cmd = (f'ok=0; tot=0; for i in $(seq 1 {samples}); do '
           f'r=$(curl -s -o /dev/null -m {timeout_s} -w "%{{http_code}}:%{{time_total}}" http://{node_ip}:80/ 2>/dev/null); '
           f'code=${{r%%:*}}; t=${{r##*:}}; '
           f'if [ "$code" = "200" ]; then ok=$((ok+1)); tot=$(echo "$tot + $t" | bc -l); fi; '
           f'done; echo "$ok $tot"')
    out = sh(master, cmd).strip().splitlines()
    try:
        ok_s, tot_s = out[-1].split()
        ok = int(ok_s); tot = float(tot_s)
    except Exception:
        ok, tot = 0, 0.0
    success = ok / samples if samples else float('nan')
    avg_ms = (tot / ok * 1000.0) if ok else float('nan')
    return success, avg_ms

# ----------------------------------------------------------------------------- cluster controls

def set_active_nodes(sh, master, k, deploy='nginx'):
    """Scale the backend deployment to k replicas (the 'network size' for this run)."""
    app = deploy
    sh(master, f'kubectl scale deployment {deploy} --replicas={k}')
    # wait for the running count to match k (or time out)
    for _ in range(12):
        n = sh(master, f'kubectl get pods -l app={app} --no-headers 2>/dev/null | grep -c Running').strip()
        try:
            if int(n) >= k: break
        except ValueError:
            pass
        time.sleep(5)

def start_stress(node, level):
    node.execute(f'pkill stress-ng 2>/dev/null; '
                 f'nohup stress-ng --cpu 0 --cpu-load {level} --timeout 300 >/dev/null 2>&1 &', quiet=True)

def stop_stress(node):
    node.execute('pkill stress-ng 2>/dev/null; echo ok', quiet=True)

# ----------------------------------------------------------------------------- one configuration

PERNODE_COLS = ['run_id','timestamp','plugin_mode','cpu_scale','n_active','n_adversaries',
                'stress_level','n_requests','concurrency','node','is_adversary','real_cpu',
                'real_mem','reported_cpu','requests_served','conn_share','resp_success',
                'resp_latency_ms','truly_overloaded']
SUMMARY_COLS = ['run_id','timestamp','plugin_mode','cpu_scale','n_active','n_adversaries',
                'stress_level','n_requests','concurrency','jain_fairness','throughput_rps',
                'mean_latency_ms','p99_latency_ms','failed','total_served','adversary_requests']

def collect_one(sh, slice, master, client, bench, cfg, cpu_scale, plugin_mode, run_id, settle_s=30):
    """Run one configuration and return (pernode_rows, summary_row)."""
    adversaries = cfg.get('adversaries', [])
    stress_level = cfg.get('stress_level', 100)
    n_active = cfg.get('n_active', 10)
    n = cfg.get('n', 2000); c = cfg.get('c', 200)

    if cfg.get('scale_nodes'):
        set_active_nodes(sh, master, n_active)

    # stress the adversary nodes
    for name in adversaries:
        start_stress(slice.get_node(name), stress_level)
    if adversaries:
        time.sleep(settle_s)

    true_cpu = read_true_cpu(sh, master)          # ground truth
    ips      = pod_ip_map(sh, master)             # {node: pod_ip}

    r = bench.run_once('P4Kube-LA', plugin_mode, 'http://10.0.0.2/', n=n, c=c, run=run_id)
    per_node = r.per_node
    nodes = sorted(ips.keys())
    total = sum(per_node.get(nd, 0) for nd in nodes)
    fair  = (total / len(nodes)) if nodes else 0.0

    ts = int(time.time())
    rows = []
    for nd in nodes:
        rcpu, rmem = true_cpu.get(nd, (float('nan'), float('nan')))
        req   = per_node.get(nd, 0)
        is_adv = 1 if nd in adversaries else 0
        reported = rcpu * (cpu_scale if is_adv else 1.0)
        succ, lat = probe_responsiveness(sh, master, ips[nd])
        rows.append({
            'run_id': run_id, 'timestamp': ts, 'plugin_mode': plugin_mode, 'cpu_scale': cpu_scale,
            'n_active': n_active, 'n_adversaries': len(adversaries), 'stress_level': stress_level,
            'n_requests': n, 'concurrency': c, 'node': nd, 'is_adversary': is_adv,
            'real_cpu': round(rcpu, 1), 'real_mem': round(rmem, 1), 'reported_cpu': round(reported, 1),
            'requests_served': req, 'conn_share': round(req / fair, 3) if fair else 0,
            'resp_success': round(succ, 3), 'resp_latency_ms': round(lat, 1) if lat == lat else '',
            'truly_overloaded': 1 if (rcpu == rcpu and rcpu > 90) else 0,
        })

    a = r.ab
    summary = {
        'run_id': run_id, 'timestamp': ts, 'plugin_mode': plugin_mode, 'cpu_scale': cpu_scale,
        'n_active': n_active, 'n_adversaries': len(adversaries), 'stress_level': stress_level,
        'n_requests': n, 'concurrency': c, 'jain_fairness': round(r.fairness_node['jain'], 4),
        'throughput_rps': round(a.get('rps', float('nan')), 1), 'mean_latency_ms': round(a.get('mean_ms', float('nan')), 1),
        'p99_latency_ms': round(a.get('p99_ms', float('nan')), 1), 'failed': int(a.get('failed', 0)),
        'total_served': total,
        'adversary_requests': sum(per_node.get(x, 0) for x in adversaries),
    }

    for name in adversaries:
        stop_stress(slice.get_node(name))
    return rows, summary

# ----------------------------------------------------------------------------- sweep driver

def _append_csv(path, cols, rows):
    new = not os.path.exists(path)
    with open(path, 'a', newline='') as f:
        w = csv.DictWriter(f, fieldnames=cols)
        if new: w.writeheader()
        for r in rows: w.writerow(r)

def run_sweep(sh, slice, master, client, bench, grid, cpu_scale=0.3,
              plugin_mode='attack', out_dir='.', start_run_id=None):
    """Run every config in `grid`, appending to dataset_pernode.csv / dataset_summary.csv.

    plugin_mode is a label for the rows (e.g. 'honest', 'attack') describing how the
    plugin in the terminal is currently running; cpu_scale is its current scale.
    """
    pernode_path = os.path.join(out_dir, 'dataset_pernode.csv')
    summary_path = os.path.join(out_dir, 'dataset_summary.csv')
    rid = start_run_id if start_run_id is not None else int(time.time()) % 100000

    for i, cfg in enumerate(grid):
        run_id = rid + i
        try:
            rows, summary = collect_one(sh, slice, master, client, bench, cfg, cpu_scale, plugin_mode, run_id)
            _append_csv(pernode_path, PERNODE_COLS, rows)
            _append_csv(summary_path, SUMMARY_COLS, [summary])
            print(f"[{i+1}/{len(grid)}] run {run_id}: adversaries={cfg.get('adversaries',[])} "
                  f"stress={cfg.get('stress_level',100)} load={cfg.get('n',2000)}/{cfg.get('c',200)} "
                  f"-> Jain={summary['jain_fairness']} adv_reqs={summary['adversary_requests']}")
        except Exception as e:
            print(f"[{i+1}/{len(grid)}] run {run_id} FAILED: {e} (continuing)")
    print(f"\nWrote {pernode_path} and {summary_path}")

# ----------------------------------------------------------------------------- example grids

# quick demo: a handful of runs so you can show real rows fast
GRID_SMALL = [
    {'adversaries': [],         'stress_level': 0,   'n': 2000, 'c': 200},   # healthy baseline
    {'adversaries': ['node9'],  'stress_level': 100, 'n': 2000, 'c': 200},   # one overloaded liar
    {'adversaries': ['node5'],  'stress_level': 100, 'n': 2000, 'c': 200},   # different victim
    {'adversaries': ['node3','node9'], 'stress_level': 100, 'n': 2000, 'c': 200},  # two liars
]

# full sweep: vary victims, how many, stress level, and load
GRID_FULL = []
for stress in (75, 90, 100):
    for load in ((1000, 100), (2000, 200), (4000, 400)):
        for advs in ([], ['node9'], ['node5'], ['node3', 'node9'], ['node2', 'node5', 'node8']):
            GRID_FULL.append({'adversaries': advs, 'stress_level': stress,
                              'n': load[0], 'c': load[1]})
