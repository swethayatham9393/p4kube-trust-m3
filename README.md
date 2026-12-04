# P4Kube Trust Study — clean-room system

**Swetha Yerramasu**

A load-aware controller for the P4Kube in-network load balancer (bmv2 P4 switch + Kubernetes on the FABRIC testbed), together with five attacks on its load telemetry and control channel, five defenses, and an ML detection study.

P4Kube balances load-aware: its controller reads each node's CPU and memory and removes a node above 90% from rotation. This project reimplements that load-aware loop in its own controller, shows that it introduces a trust problem (nodes can lie about their load), and defends against it..

> This work **reproduces and extends** P4Kube. It does not replace or re-release it; the original in-network load balancer is the work of its authors (see **Credit & upstream** below). The earlier Milestone 3 version of this study (attacks injected inside P4Kube's Go plugin, light nginx backend) is kept in this repository's commit history (commit `b0cb519`).

## Contents

| File | What it is |
|---|---|
| `controller.py` | Our controller: read true load → inject attack → defend → decide → push the eligible pool to the switch (register writes over the bmv2 Thrift CLI). All five defenses live here. |
| `collector.py` | Per-node dataset rows: true vs reported load, traffic served, probe success/latency. |
| `heavy_server.py`, `heavy_backend.yaml` | CPU-bound backend (one pod per worker, NodePort with `externalTrafficPolicy: Local`), so overload shows up as latency. |
| `loadgen.py` | Load generator run on the client; attributes each response to the node that served it. |
| `burn.py` | Creates real overload inside a node's own heavy-server pod. |
| `clean_room.ipynb` | Runs everything on the FABRIC slice: health gate, switch restart + forwarding rules, deploy, controller check, probe test, Run A (defenses), Run B (ML dataset). |
| `detect.py`, `ml_detect.py` | Detection analysis; `ml_detect.py` trains four models and compares observed vs reported signals. |
| `data/` | `cleanroom_runA.csv` (39 runs, 390 rows) and `cleanroom_mlset.csv` (78 runs, 780 rows). |
| `results/` | Result tables and `ML_RESULTS.md`. |
| `paper/` | The paper: `main.tex` (IEEE conference format), its three figures, and the compiled PDF. |
| `docs/` | `SETUP_NOTES.md` (all setup findings), `DEFENSE_MAP.md`, `ARCHITECTURE_NOTES.md`. |

## Attacks and defenses

Attacks: under-report, over-report, memory lie, collusion, forged control packet.
Defenses: **CrossCheck** (true load from metrics-server), **Watchdog** (direct probe, flags a node > 2× slower than the median node), **Reputation** (trust drops only when a node hides load), **CounterCheck** (traffic-share skew / entropy), **ControlAuth** (HMAC on control messages). See `docs/DEFENSE_MAP.md`.

## Results

**Run A — defenses (3 repeats, 39 runs; `results/runA_summary.csv`)**

- Every attack lands with defenses off (15/15 runs); the full defense recovers in 15/15.
- Watchdog alone — trusting no report — removed every overloaded liar (6/6 runs).
- Probe latency separates cleanly: healthy 135–175 ms, overloaded 479–533 ms.
- One run where CrossCheck alone would have failed (true CPU 89 %, just under its 90 % threshold) was caught by the Watchdog.

**Run B — ML detection (78 runs, 780 rows, random liars; `results/ML_RESULTS.md`)**

| Features | Best F1 |
|---|---|
| Observed behaviour only | 0.95 |
| Node's own reports only | 0.89 |
| Both | 0.99 (1 false alarm in 582 honest nodes) |

## Running it

On the FABRIC JupyterHub, upload the `.py` files, `heavy_backend.yaml` and `clean_room.ipynb` to the home folder and follow the notebook top to bottom. Every session: §0 → §1 `gate()` → §3. Analysis: `python3 ml_detect.py data/cleanroom_mlset.csv --out results/`.

---

## Credit & upstream

This project builds directly on **P4Kube** by Garegin Grigoryan, Kevin Penkowski
and Minseok Kwon:

- Original repository: https://github.com/gareging/P4Kube
- Paper: G. Grigoryan, K. Penkowski, M. Kwon, *"P4Kube: In-Network Load Balancer
  for Kubernetes,"* 2025 IEEE 22nd Consumer Communications & Networking
  Conference (CCNC), pp. 1–6, 2025.

```bibtex
@inproceedings{grigoryan2025p4kube,
  title={P4Kube: In-Network Load Balancer for Kubernetes},
  author={Grigoryan, Garegin and Penkowski, Kevin and Kwon, Minseok},
  booktitle={2025 IEEE 22nd Consumer Communications \& Networking Conference (CCNC)},
  pages={1--6},
  year={2025},
  organization={IEEE}
}
```

Everything in this repository (the controller, attacks, defenses, backend,
dataset tooling, notebook and analysis) is new for this study. The original
P4Kube source is **not** vendored into this repository — the notebook expects a
FABRIC slice set up with the original P4Kube (switch program `build/p4kube.json`);
clone it from the link above.
