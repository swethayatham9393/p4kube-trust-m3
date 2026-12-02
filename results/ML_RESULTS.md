# ML detection results — Run B (Dec 2, 2026)

Dataset: `cleanroom_mlset.csv` — 78 undefended runs × 10 nodes = 780 rows.
Liars picked at random (seeded), lie strength 10/30/50 %, stress 60 % or 100 %, 1–3 colluders, light (800) and heavy (1500) traffic.
Validation: 5-fold GroupKFold by run (no run appears in both training and test).

## Task 1 — "Is this node lying about its load?"

F1 score (higher is better, 1.0 = perfect):

| Features the model sees | Decision tree | Logistic reg. | Random forest | Gradient boosting |
|---|---|---|---|---|
| Observed only (traffic share, probe latency, latency vs run median, probe success) | 0.89 | 0.94 | 0.91 | **0.95** |
| Reported only (the node's own CPU/memory claim) | 0.62 | 0.61 | 0.76 | 0.89 |
| Observed + reported | **0.99** | 0.96 | 0.99 | **0.99** |

Share of liars caught (gradient boosting):

| Attack | Stress | Observed only | Reported only | Observed + reported |
|---|---|---|---|---|
| Under-report | 100 % (overloaded) | **100 %** | 67 % | 100 % |
| Under-report | 60 % (busy, not overloaded) | 83 % | 50 % | 100 % |
| Collusion | 100 % | 97 % | 100 % | 100 % |
| Over-report | 0 % | 100 % | 100 % | 100 % |
| Memory lie | 0 % | 100 % | 92 % | 100 % |
| **False alarms on honest nodes** | | 5 of 582 | 6 of 582 | **1 of 582** |

Most useful features (random forest, permutation importance): reported_cpu, conn_share, lat_ratio. Raw latency adds little once the relative latency (lat_ratio) is known; probe success never dropped below 1.0, so it carried no signal.

## Task 2 — "Is this node affected by ANY attack (including the forged packet)?"

F1: observed only 0.66–0.70 · reported only 0.55–0.84 · observed + reported 0.89–0.93.
Harder because "getting no traffic" is ambiguous: in a forged-boost run, all 9 bystander nodes also get 0 traffic, so an over-reporting liar (dropped → 0 traffic) looks like a bystander.

## What it means

1. **Behaviour beats self-reports.** Watching what a node does (observed only, F1 0.95) catches liars far better than reading what it claims (reported only, F1 0.61–0.89). That's the core thesis claim, now on 780 rows with random liars.
2. **Lies are designed to look normal**, so the report alone is weakest exactly on under-reporting (50–67 % caught): a lied "30 % CPU" looks like any healthy node.
3. **Overloaded liars are always caught by behaviour alone (100 %).** The harder case is a node that lies but is only busy (60 %), not overloaded: it behaves almost normally (latency 1.2× the median vs 3.6× when overloaded) — 83 % caught.
4. **Combining both is best (F1 0.99, 1 false alarm in 582).** The mismatch between what a node says and what it does is the strongest signal — the ML version of CrossCheck + Watchdog together.
5. **Honest caveat:** over-reporters and memory liars are spotted by their *effect* (the load-aware rule dropped them, so they get 0 traffic), not the lie itself. Task 2 shows the limit: zero traffic alone can't tell *why* a node was dropped.
