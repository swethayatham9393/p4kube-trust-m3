# P4Kube Trust Study (Milestone 3)

A robustness / trust study of **P4Kube**'s load-aware (LA) load balancing, built as
a Computer Networks course project by **Swetha Yerramasu**.

> This work **reproduces and extends** P4Kube. It does not replace or re-release it.
> All of the original in-network load-balancing system is the work of its authors
> (see **Credit & upstream** below). What is new here is the trust analysis: a set
> of attacks on the load signal P4Kube trusts, a defense, and a labeled dataset.

---

## Latest: clean-room system (December 2026) — see `cleanroom/`

The M3 study above injected the lies inside P4Kube's Go plugin. The follow-up in
`cleanroom/` rebuilds the whole loop from scratch: our own Python controller
replaces the plugin and drives the switch directly (read true load → inject the
lie → defend → decide → push), on a CPU-bound backend, with five defenses
(CrossCheck, Watchdog, Reputation, CounterCheck, ControlAuth) and two new runs on
the live slice:

- **Run A — defenses (39 runs, 3 repeats):** every attack lands with defenses off
  (15/15); the full defense recovers in 15/15; the Watchdog alone, trusting no
  report, removes every overloaded liar (6/6).
- **Run B — ML detection (78 runs, 780 rows, random liars):** observed behaviour
  alone reaches F1 0.95, the node's own reports alone F1 0.89, both together F1 0.99.

Why observed-only detection now works when the M3 result above (F1 0.06) said it
couldn't: the M3 runs used a light nginx backend that stayed fast even at 100 % CPU,
and two measurement issues found during the clean-room bring-up hid the overload —
probing a node through its NodePort is answered by pods on other nodes, and CPU
stress started outside Kubernetes never slowed the service. Details in
`cleanroom/docs/SETUP_NOTES.md`; overview in `cleanroom/README.md`.

---

# Milestone 3 study (earlier stage)

The sections below describe the original M3 study, which injected the lies inside P4Kube's Go plugin on a light nginx backend. It is kept here as the first stage of the work.

## What this project is about

P4Kube runs an in-network (P4/bmv2 switch) load balancer for Kubernetes. In its
**load-aware** mode, a small controller (the "kubectl plugin") reads each node's
CPU and memory, and tells the switch to stop sending traffic to any node above
90%. The switch **trusts** those numbers — nothing checks whether a node's
self-reported load is actually true.

This project asks: **what happens when a node reports load that isn't true?**

We show that a node can manipulate the load signal to either keep receiving
traffic while overloaded, or shed its traffic onto others — and that the switch
has no way to tell. We then add a controller-side cross-check that catches the
lie by comparing the reported load against the cluster's ground-truth metrics,
and we build a labeled dataset so the detection can be learned.

## The attacks studied

| Attack | What the node does | Effect |
|--------|--------------------|--------|
| Under-report CPU | overloaded node claims low CPU | switch keeps sending it traffic while it drowns |
| Over-report CPU | healthy node claims ~99% CPU | switch drops it; its load is dumped on the others |
| Memory lie | node claims ~99% memory | same drop, via the memory channel (the switch checks both) |
| Forged control packet | node sends the switch its own replica list | erase a victim (0 traffic) or list itself many times (extra traffic) |
| Collusion | several nodes lie at once | the imbalance compounds |

Network variations: different cluster sizes (5/10/20/50 backends) and a heavier,
CPU-bound backend (so overload also shows up in response latency).

## The defense (cross-check)

The reported load can be faked, but the cluster's own metrics-server holds the
*true* value (the plugin's lie is applied **after** that value is read). The
defense reads the true CPU directly and excludes a node that is really
overloaded, regardless of what it reported. See `lbbench/lbbench_trust.py`.

## The dataset

For every node in every run we record what the switch can observe (traffic
received, share of fair load, responsiveness) together with the reported load
(fakeable) **and** the ground-truth label (is the node truly overloaded). This
is the training data for a model that predicts overload from observable signals
instead of trusting the self-report. Columns are documented in
`docs/M3_Dataset_Description_Swetha_Yerramasu.pdf`.

---

## Repository layout

```
plugin/      main.go_LBBENCH_TRUST   the P4Kube kubectl plugin with the telemetry knob
                                     (one node/several can under- or over-report CPU/memory)
lbbench/     lbbench.py              the M2 benchmark harness (per-node accounting, Jain fairness)
             lbbench_trust.py        the trust study + cross-check defense
dataset/     build_dataset.py        first dataset collector (baseline + under-report)
             build_dataset_ext.py    extended collector (all attack types, cluster sizes, heavy backend)
             forge_control_packet.py the forged-packet attack (talks straight to the switch)
             HOW_TO_RUN_ATTACKS.md   exact command for each attack + what it should show
             *.csv                   the collected dataset (added as runs complete)
notebook/    P4Kube_M3_clean.ipynb   the FABRIC driver notebook (load slice -> recover -> run)
recovery/    p4kube_recover.py       one-shot slice recovery after a node reboot
analysis/    analyze_master.py       builds the figures + the truly-overloaded classifier
             analyze_scenarios.py    per-attack detection (data-plane vs reported) + gaps
             fig_attacks.png         adversary's traffic share by attack type
             fig_decouple.png        reported vs true load (the lie, visualized)
             fig_classifier.png      detection accuracy: data-plane vs reported load
             fig_scenarios.png       per-attack detection F1, all five attacks
             classifier_report.txt   the truly-overloaded classifier numbers
             scenario_report.txt     per-attack detection numbers + reported-true gaps
docs/        M3_Results_*.pdf        the M3 results write-up
             M3_Dataset_Description_*.pdf
```

## M3 headline result (light nginx backend)

All five attacks succeed on the live cluster. A truly-overloaded node that
under-reports keeps its full share of traffic while the switch sees nothing wrong.
On an expanded dataset of ~1,550 labeled rows (56 runs, CPU swept 50-100%), a
classifier confirms the vulnerability: using only the signals the switch observes,
a truly-overloaded node is essentially undetectable (recall 0.43, F1 0.06). Adding
the (fakeable) reported load only reaches F1 0.45 -- fewer than half the overloaded
nodes -- so reliable detection needs the independent ground-truth read the
cross-check defense uses. See `analysis/` (run `analyze_master.py` on
`dataset/dataset_master_pernode.csv`) and the paper.

Extending the detection to **all five attacks** (run `analyze_scenarios.py`) gives
a consistent picture. From data-plane signals alone, **no** attack is reliably
caught -- every detection F1 is at or below 0.17. Adding the reported load only
helps where the lie inflates the reported value: over-report and the memory lie
(which claim ~99%) are flagged trivially, under-report and collusion only partly,
and the forged packet not at all -- because it never alters the reported number.
What actually separates the telemetry lies is the gap between reported and true
load (the signal the cross-check reads), which is large for under-report,
over-report and the memory lie but **zero** for the forged packet, whose report is
honest. This is why the cross-check defends the four telemetry lies yet cannot see
the forged packet, which instead needs the control channel authenticated.

## How to run (M3 study)

The experiments run on a FABRIC slice. The short version:

1. Clone the **original** P4Kube and stand up the slice following its README
   (link below). This gives you the working switch + cluster.
2. Put `plugin/main.go_LBBENCH_TRUST` in `~/P4Kube/kubectl-plugin/` on master and
   build it (`cp main.go_LBBENCH_TRUST main.go && go build -o kubectl-p4_loadbalancer main.go`).
3. Open `notebook/P4Kube_M3_clean.ipynb`, load the slice, recover if needed.
4. Follow `dataset/HOW_TO_RUN_ATTACKS.md` — it gives the exact plugin command and
   dataset grid for each attack.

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

The files under `plugin/` are a modified version of the upstream kubectl plugin;
everything else here (the attacks, the defense, the dataset tooling, the
recovery and driver notebook) is new for this study. The original P4Kube source
is **not** vendored into this repository — clone it from the link above.
