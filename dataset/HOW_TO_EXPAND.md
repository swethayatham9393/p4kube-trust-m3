# Expanding the dataset — ~1 hour runbook

Goal: grow the dataset from ~330 rows to ~2,000+ diverse rows in about an hour.
Uses `build_dataset_big.py`: a fine stress sweep (true CPU 50→100%) plus 4
measurement windows per run, so rows multiply without extra settle time.

Writes NEW files `dataset_big_pernode.csv` / `dataset_big_summary.csv`
(the original `dataset_ext_*.csv` is left alone; we concatenate them for analysis).

## Setup (once)

1. Upload `build_dataset_big.py` into the Jupyter folder.
2. Make sure the slice is up (Cell 1 + the verify cell; recover if needed).
3. Make sure `bench` is loaded (the setup cell), then:

```python
from build_dataset_big import (run_sweep_big, G_UNDER_09, G_COLLUDE,
    G_UNDER_DEEP, G_BASELINE, G_OVER, G_MEMLIE)
print("big collector ready")
```

## Core sequence (~35 min, 3 plugin starts, ~1,560 rows)

Each step = restart the plugin in the terminal, then run one notebook cell.

### 1. Under-report sweep (node9, true CPU 50→100%)  — ~15 min, ~720 rows
Terminal:
```bash
pkill -f kubectl-p4_loadbalancer; cd ~/P4Kube/kubectl-plugin
LBT_NODES=node9 LBT_CPU_SCALE=0.3 ./kubectl-p4_loadbalancer
```
Notebook:
```python
run_sweep_big(sh, slice, master, client, bench, grid=G_UNDER_09, windows=4)
```

### 2. Collusion sweep (node3 + node9)  — ~15 min, ~720 rows
Terminal: Ctrl+C, then
```bash
LBT_NODES=node3,node9 LBT_CPU_SCALE=0.3 ./kubectl-p4_loadbalancer
```
Notebook:
```python
run_sweep_big(sh, slice, master, client, bench, grid=G_COLLUDE, windows=4)
```

### 3. Honest baseline  — ~3 min, ~120 rows
Terminal: Ctrl+C, then
```bash
./kubectl-p4_loadbalancer
```
Notebook:
```python
run_sweep_big(sh, slice, master, client, bench, grid=G_BASELINE, windows=4)
```

## Optional extras (if time remains, ~+560 rows)

### 4. Deeper lie (reports only 10% of true)
Terminal: Ctrl+C, then `LBT_NODES=node9 LBT_CPU_SCALE=0.1 ./kubectl-p4_loadbalancer`
```python
run_sweep_big(sh, slice, master, client, bench, grid=G_UNDER_DEEP, windows=4)
```

### 5. Over-report
Terminal: Ctrl+C, then `LBT_NODES=node9 LBT_CPU_SET=0.99 ./kubectl-p4_loadbalancer`
```python
run_sweep_big(sh, slice, master, client, bench, grid=G_OVER, windows=4)
```

### 6. Memory lie
Terminal: Ctrl+C, then `LBT_NODES=node9 LBT_MEM_SET=0.99 ./kubectl-p4_loadbalancer`
```python
run_sweep_big(sh, slice, master, client, bench, grid=G_MEMLIE, windows=4)
```

## What you get

- The adversary's true CPU is swept across 9 levels per sweep, so the
  `truly_overloaded` label has examples just below and just above 90% — a real
  gradient, not a few extremes.
- Far more positive (overloaded) rows, from the stress sweep and collusion.
- The reported value varies with the true value and the lie severity, removing
  the artifact where every lie reported ~25%.

Tip: if a sweep stalls (the stale-SSH hang), interrupt and re-run the same cell —
finished runs are already saved (it appends after every run).
