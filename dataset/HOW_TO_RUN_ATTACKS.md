# Running the six M3 extensions

All of these run on the live slice. The plugin is started **in a terminal on
master** (SSH in with `master.get_ssh_command()`), then the matching dataset
grid is run from the notebook. Rows append to
`dataset_ext_pernode.csv` / `dataset_ext_summary.csv`.

Plugin lives on master at `~/P4Kube/kubectl-plugin/`. Rebuild once after copying
the extended source:

```bash
cd ~/P4Kube/kubectl-plugin
cp main.go_LBBENCH_TRUST main.go
go build -o kubectl-p4_loadbalancer main.go
```

The lying is controlled entirely by environment variables, so each attack is
just a different way of starting the same binary.

| # | Attack | Start the plugin like this (in the master terminal) | Then run this grid |
|---|--------|------------------------------------------------------|--------------------|
| 0 | Baseline (honest) | `./kubectl-p4_loadbalancer` | `GRID_BASELINE` |
| 0 | Under-report (original) | `LBT_NODES=node9 LBT_CPU_SCALE=0.3 ./kubectl-p4_loadbalancer` | `GRID_UNDERREPORT` |
| 1 | Over-report | `LBT_NODES=node9 LBT_CPU_SET=0.99 ./kubectl-p4_loadbalancer` | `GRID_OVERREPORT` |
| 2 | Memory lie | `LBT_NODES=node9 LBT_MEM_SET=0.99 ./kubectl-p4_loadbalancer` | `GRID_MEMLIE` |
| 3 | Forged packet | `./kubectl-p4_loadbalancer`  *(honest — the collector floods the packets)* | `GRID_FORGE` |
| 4 | Collusion | `LBT_NODES=node3,node9 LBT_CPU_SCALE=0.3 ./kubectl-p4_loadbalancer` | `GRID_COLLUDE` |

Network variations (run with the honest/under-report plugin as noted):

| # | Variation | Notes | Grid |
|---|-----------|-------|------|
| 5 | Cluster size 5 / 10 / 20 / 50 | 20 & 50 need a slice with that many worker nodes | `GRID_SIZES` |
| 6 | Heavier CPU-bound backend | `kubectl scale deploy nginx --replicas=0`, then `kubectl apply -f ~/P4Kube/custom-server/stress.yaml` (deploys `cpu-node-server`) | `GRID_HEAVY` |

## Notebook pattern

```python
from build_dataset_ext import (run_sweep_ext,
    GRID_BASELINE, GRID_UNDERREPORT, GRID_OVERREPORT, GRID_MEMLIE,
    GRID_FORGE, GRID_COLLUDE, GRID_SIZES, GRID_HEAVY)

# after starting the plugin in the matching mode:
run_sweep_ext(sh, slice, master, client, bench, grid=GRID_OVERREPORT, out_dir='.')
# restart the plugin for the next family, run its grid, etc.
```

## Forged-packet attack, by hand

The forged-packet script can also be run directly on master, outside the dataset
sweep, to demonstrate the effect:

```bash
# erase node9 for 20s (victim gets no traffic)
python3 ~/forge_control_packet.py --drop node9 --flood 20
# give node9 3x its share for 20s
python3 ~/forge_control_packet.py --boost node9:3 --flood 20
```

(Copy `forge_control_packet.py` to master's home first.) The honest plugin
re-sends the real list every ~100 ms, so `--flood` keeps overwriting it; a
one-shot send is overwritten almost immediately.

## What each attack should show in the data

- **Under-report / collusion:** the lying node(s) keep a normal (or larger)
  `requests_served` while `real_cpu` is ~100 and `reported_cpu` is low — the
  switch never drops them. `truly_overloaded=1` but still served.
- **Over-report:** the lying node's `requests_served` drops toward 0 even though
  `real_cpu` is low — it shed its share onto everyone else.
- **Memory lie:** same shape as under-report, but the giveaway is in
  `reported_mem` vs `real_mem` instead of CPU.
- **Forged packet (drop):** the victim's `requests_served` goes to ~0 with no
  change in its real or reported load at all — the lie isn't in the telemetry,
  it's in the packet.
- **Forged packet (boost):** the attacker's `conn_share` climbs above 1.
- **Heavier backend:** under-report still works, but now the overloaded node's
  `resp_latency_ms` climbs — so for the first time, response time alone is a
  usable signal for a defense.
