"""
analyze_scenarios.py  —  Per-scenario ML detection for the P4Kube trust study (M3).

Runs the detection question across ALL attack types, not just under-report, and
answers two things Swetha asked:

  (1) For each attack, can a model flag the adversary node from what the switch
      can observe (data-plane only)?
  (2) Does adding the (fakeable) reported load help -- and for which attacks?

It also checks the defense signal (|reported - true| gap) per attack, which is
what the cross-check uses, to show which attacks it covers and which it misses.

Reads dataset_master_pernode.csv. Writes:
  scenario_report.txt        the per-scenario numbers
  fig_scenarios.png          data-plane-only vs +reported detection F1, per attack
"""

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import GroupKFold, cross_val_predict, LeaveOneGroupOut
from sklearn.metrics import precision_score, recall_score, f1_score

plt.rcParams.update({"font.size": 11, "axes.grid": True, "grid.alpha": 0.3,
                     "figure.dpi": 130, "savefig.bbox": "tight"})

d = pd.read_csv("dataset_master_pernode.csv")
for c in ["resp_latency_ms"]:
    d[c] = pd.to_numeric(d[c], errors="coerce")

ATTACKS = ["under_report", "over_report", "mem_lie", "forge", "collude"]
LABEL = {"under_report": "under-report", "over_report": "over-report",
         "mem_lie": "memory lie", "forge": "forged pkt", "collude": "collusion"}

DATAPLANE = ["requests_served", "conn_share", "resp_success", "resp_latency_ms", "n_requests"]
REPORTED  = ["reported_cpu", "reported_mem"]

# Honest (negative) pool: every non-adversary node row, from every run.
honest = d[d.is_adversary == 0].copy()

def detect(attack, features):
    """Flag the adversary node for one attack family vs the honest pool.
    positives = adversary rows in this attack; negatives = all honest rows.
    Split by run (GroupKFold) so test runs are unseen. Returns (prec, rec, f1, n_pos, n_runs)."""
    pos = d[(d.attack_type == attack) & (d.is_adversary == 1)].copy()
    if len(pos) == 0:
        return None
    sub = pd.concat([pos, honest], ignore_index=True)
    y = sub.is_adversary.values
    groups = sub.run_id.values
    X = sub[features].fillna(0).values
    n_runs = sub.run_id.nunique()
    n_splits = min(5, n_runs)
    if n_splits < 2:
        return dict(prec=float("nan"), rec=float("nan"), f1=float("nan"),
                    n_pos=int(y.sum()), n_runs=n_runs)
    cv = GroupKFold(n_splits=n_splits)
    clf = DecisionTreeClassifier(max_depth=4, class_weight="balanced", random_state=0)
    pred = cross_val_predict(clf, X, y, cv=cv, groups=groups)
    return dict(prec=precision_score(y, pred, zero_division=0),
                rec=recall_score(y, pred, zero_division=0),
                f1=f1_score(y, pred, zero_division=0),
                n_pos=int(y.sum()), n_runs=n_runs)

def gap_signal(attack):
    """The defense signal: how far the adversary's reported load sits from its
    true load. CPU gap and MEM gap, mean over adversary rows."""
    a = d[(d.attack_type == attack) & (d.is_adversary == 1)]
    cpu_gap = (a.reported_cpu - a.real_cpu).mean()
    mem_gap = (a.reported_mem - a.real_mem).mean()
    return cpu_gap, mem_gap

def signature(attack):
    """What the adversary looks like on the wire."""
    a = d[(d.attack_type == attack) & (d.is_adversary == 1)]
    return dict(share=a.conn_share.mean(), lat=a.resp_latency_ms.mean(),
                succ=a.resp_success.mean(), served=a.requests_served.mean())

lines = []
lines.append("=" * 78)
lines.append("PER-SCENARIO DETECTION  —  P4Kube trust study (M3)")
lines.append("=" * 78)
lines.append("Task: flag the adversary node vs the honest-node pool "
             f"({len(honest)} honest rows).")
lines.append("Model: decision tree (depth 4), GroupKFold by run (test runs unseen).")
lines.append("")
lines.append(f"{'attack':14s} {'rows':>5s} {'runs':>5s} | "
             f"{'DATA-PLANE ONLY':>22s} | {'+ REPORTED LOAD':>22s}")
lines.append(f"{'':14s} {'(pos)':>5s} {'':>5s} | "
             f"{'prec':>6s} {'rec':>6s} {'F1':>6s} | {'prec':>6s} {'rec':>6s} {'F1':>6s}")
lines.append("-" * 78)

results = {}
for atk in ATTACKS:
    dp = detect(atk, DATAPLANE)
    rp = detect(atk, DATAPLANE + REPORTED)
    if dp is None:
        continue
    results[atk] = (dp, rp)
    lines.append(f"{LABEL[atk]:14s} {dp['n_pos']:5d} {dp['n_runs']:5d} | "
                 f"{dp['prec']:6.2f} {dp['rec']:6.2f} {dp['f1']:6.2f} | "
                 f"{rp['prec']:6.2f} {rp['rec']:6.2f} {rp['f1']:6.2f}")

lines.append("")
lines.append("Attack signature (what the adversary looks like on the wire):")
lines.append(f"{'attack':14s} {'share':>7s} {'lat(ms)':>8s} {'success':>8s} {'served':>8s}")
lines.append("-" * 50)
for atk in ATTACKS:
    s = signature(atk)
    lines.append(f"{LABEL[atk]:14s} {s['share']:7.2f} {s['lat']:8.2f} "
                 f"{s['succ']:8.2f} {s['served']:8.0f}")

lines.append("")
lines.append("Defense signal  —  reported minus true load, for the adversary:")
lines.append("(the cross-check flags a large gap; forge goes around the report, so gap~0)")
lines.append(f"{'attack':14s} {'CPU gap':>9s} {'MEM gap':>9s}")
lines.append("-" * 36)
for atk in ATTACKS:
    cg, mg = gap_signal(atk)
    lines.append(f"{LABEL[atk]:14s} {cg:9.1f} {mg:9.1f}")

report = "\n".join(lines)
print(report)
open("scenario_report.txt", "w").write(report + "\n")

# ----------------------------------------------------------------------------- figure
fig, ax = plt.subplots(figsize=(8.4, 4.4))
atks = [a for a in ATTACKS if a in results]
x = np.arange(len(atks))
w = 0.38
dp_f1 = [results[a][0]["f1"] for a in atks]
rp_f1 = [results[a][1]["f1"] for a in atks]
ax.bar(x - w/2, dp_f1, w, label="data-plane signals only",
       color="#9aa7b0", edgecolor="black", lw=0.6)
ax.bar(x + w/2, rp_f1, w, label="+ reported load (fakeable)",
       color="#3a7ca5", edgecolor="black", lw=0.6)
for i, v in enumerate(dp_f1):
    ax.text(i - w/2, v + 0.02, f"{v:.2f}", ha="center", fontsize=9)
for i, v in enumerate(rp_f1):
    ax.text(i + w/2, v + 0.02, f"{v:.2f}", ha="center", fontsize=9)
ax.set_xticks(x); ax.set_xticklabels([LABEL[a] for a in atks], rotation=15, ha="right")
ax.set_ylabel("detection F1 (flagging the adversary)")
ax.set_ylim(0, 1.15)
ax.set_title("Can we catch each attack from observable signals?")
ax.legend(loc="upper center", ncol=2)
plt.savefig("fig_scenarios.png")
plt.close()
print("\nwrote fig_scenarios.png")
