"""
analyze.py  —  Build figures + classifier results for the P4Kube trust study (M3).

Reads dataset_master_pernode.csv and writes:
  fig_attacks.png      the adversary node's outcome across every attack type
  fig_decouple.png     reported load vs true load for the lying nodes
  fig_classifier.png   detection accuracy, data-plane-only vs +reported load
  classifier_report.txt the numbers, printed and saved

The classifier predicts `truly_overloaded` (real CPU > 90%) from the signals the
switch can observe. The key question: can an overloaded node that is lying be
detected from observable signals alone?
"""

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import GroupKFold, cross_val_predict
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

plt.rcParams.update({"font.size": 11, "axes.grid": True, "grid.alpha": 0.3,
                     "figure.dpi": 130, "savefig.bbox": "tight"})

d = pd.read_csv("dataset_master_pernode.csv")
d['truly_overloaded'] = ((d['is_adversary']==1)&(d['stress_level']>90)).astype(int)

ATTACK_ORDER = ["baseline", "under_report", "over_report", "mem_lie", "forge", "collude"]
ATTACK_LABEL = {"baseline": "baseline", "under_report": "under-report",
                "over_report": "over-report", "mem_lie": "memory lie",
                "forge": "forged pkt", "collude": "collusion"}

# ----------------------------------------------------------------------------- Figure 1: attack signatures
# For each attack, the adversary node's share of traffic (conn_share). For forge
# we split erase vs boost. 1.0 = fair share; 0 = starved; >1 = grabbing extra.
def adv_share(df):
    rows = []
    for atk in ATTACK_ORDER:
        sub = df[df.attack_type == atk]
        if atk == "baseline":
            # no adversary; show the average node (≈1.0)
            rows.append(("baseline", sub.conn_share.mean()))
        elif atk == "forge":
            adv = sub[sub.is_adversary == 1]
            erase = adv[adv.conn_share < 0.5].conn_share.mean()
            boost = adv[adv.conn_share >= 0.5].conn_share.mean()
            rows.append(("forged: erase", erase))
            rows.append(("forged: boost", boost))
        else:
            adv = sub[sub.is_adversary == 1]
            rows.append((ATTACK_LABEL[atk], adv.conn_share.mean()))
    return rows

rows = adv_share(d)
labels = [r[0] for r in rows]
vals = [r[1] for r in rows]
colors = []
for v in vals:
    if v < 0.5:
        colors.append("#d1495b")       # starved / erased
    elif v > 1.5:
        colors.append("#e8a33d")       # grabbing extra
    else:
        colors.append("#3a7ca5")       # normal-looking share

fig, ax = plt.subplots(figsize=(8, 4.2))
bars = ax.bar(labels, vals, color=colors, edgecolor="black", linewidth=0.6)
ax.axhline(1.0, ls="--", color="gray", lw=1, label="fair share (1.0)")
ax.set_ylabel("adversary node's share of fair traffic")
ax.set_title("What the lying node ends up with, by attack type")
for b, v in zip(bars, vals):
    ax.text(b.get_x() + b.get_width()/2, v + 0.05, f"{v:.2f}",
            ha="center", va="bottom", fontsize=9)
ax.legend(loc="upper left")
plt.xticks(rotation=20, ha="right")
plt.savefig("fig_attacks.png")
plt.close()
print("wrote fig_attacks.png")

# ----------------------------------------------------------------------------- Figure 2: reported vs true load
# The lie, visualized: for adversary nodes, reported load vs true load. Honest
# nodes sit on the diagonal; liars sit far off it.
fig, ax = plt.subplots(figsize=(6.2, 5.4))
honest = d[d.is_adversary == 0]
ax.scatter(honest.stress_level, honest.reported_cpu, s=14, color="#9aa7b0",
           alpha=0.5, label="honest nodes")
# adversaries, colored by attack
adv_colors = {"under_report": "#3a7ca5", "collude": "#16697a",
              "over_report": "#d1495b", "mem_lie": "#8b5fbf", "forge": "#4c956c"}
for atk, c in adv_colors.items():
    a = d[(d.attack_type == atk) & (d.is_adversary == 1)]
    # for mem_lie the lie is in memory; plot reported_mem there
    if atk == "mem_lie":
        ax.scatter(a.stress_level, a.reported_mem, s=55, color=c, edgecolor="black",
                   linewidth=0.5, marker="s", label="memory lie (mem axis)")
    else:
        ax.scatter(a.stress_level, a.reported_cpu, s=55, color=c, edgecolor="black",
                   linewidth=0.5, label=ATTACK_LABEL[atk])
ax.plot([0, 100], [0, 100], ls="--", color="black", lw=1, label="honest (reported = true)")
ax.axhline(90, color="red", ls=":", lw=1)
ax.text(2, 92, "90% threshold", color="red", fontsize=8)
ax.set_xlabel("imposed true load (stress %)")
ax.set_ylabel("reported load (%)")
ax.set_title("The lie, visualized: reported vs true load")
ax.legend(fontsize=8, loc="upper center", ncol=2)
ax.set_xlim(-3, 103); ax.set_ylim(-3, 108)
plt.savefig("fig_decouple.png")
plt.close()
print("wrote fig_decouple.png")

# ----------------------------------------------------------------------------- Classifier
# Predict truly_overloaded from observable signals. Two feature sets:
#   data-plane only : what the switch sees about traffic + responsiveness
#   + reported load : add the (attacker-controlled) self-report
DATAPLANE = ["requests_served", "conn_share", "resp_success", "resp_latency_ms", "n_requests"]
REPORTED  = ["reported_cpu", "reported_mem"]

y = d.truly_overloaded.values
groups = d.run_id.values     # split by RUN so test runs are unseen
gkf = GroupKFold(n_splits=5)

def evaluate(features, name):
    X = d[features].fillna(0).values
    clf = DecisionTreeClassifier(max_depth=4, class_weight="balanced", random_state=0)
    pred = cross_val_predict(clf, X, y, cv=gkf, groups=groups)
    acc = accuracy_score(y, pred)
    prec = precision_score(y, pred, zero_division=0)
    rec = recall_score(y, pred, zero_division=0)
    f1 = f1_score(y, pred, zero_division=0)
    return dict(name=name, acc=acc, precision=prec, recall=rec, f1=f1), pred

res_dp, pred_dp = evaluate(DATAPLANE, "data-plane only")
res_all, pred_all = evaluate(DATAPLANE + REPORTED, "+ reported load")

# feature importances from a full-data fit (for discussion)
clf_full = DecisionTreeClassifier(max_depth=4, class_weight="balanced", random_state=0)
clf_full.fit(d[DATAPLANE + REPORTED].fillna(0).values, y)
imp = sorted(zip(DATAPLANE + REPORTED, clf_full.feature_importances_),
             key=lambda t: -t[1])

lines = []
lines.append("Classifier: predict truly_overloaded (real CPU > 90%) from observable signals")
lines.append(f"Dataset: {len(d)} node-rows over {d.run_id.nunique()} runs; "
             f"positives (truly overloaded) = {int(y.sum())} ({100*y.mean():.1f}%)")
lines.append("Evaluation: 5-fold GroupKFold by run (test runs unseen), decision tree (depth 4)\n")
for r in (res_dp, res_all):
    lines.append(f"  {r['name']:16s}  accuracy={r['acc']:.3f}  "
                 f"precision={r['precision']:.3f}  recall={r['recall']:.3f}  F1={r['f1']:.3f}")
lines.append("\nFeature importances (depth-4 tree, all features):")
for f, v in imp:
    lines.append(f"  {f:18s} {v:.3f}")
report = "\n".join(lines)
print("\n" + report)
open("classifier_report.txt", "w").write(report + "\n")

# ----------------------------------------------------------------------------- Figure 3: classifier bars
fig, ax = plt.subplots(figsize=(7, 4.2))
metrics = ["accuracy", "recall", "f1"]
x = np.arange(len(metrics))
w = 0.36
dp_vals = [res_dp["acc"], res_dp["recall"], res_dp["f1"]]
all_vals = [res_all["acc"], res_all["recall"], res_all["f1"]]
ax.bar(x - w/2, dp_vals, w, label="data-plane signals only", color="#9aa7b0", edgecolor="black", lw=0.6)
ax.bar(x + w/2, all_vals, w, label="+ reported load (fakeable)", color="#3a7ca5", edgecolor="black", lw=0.6)
for i, v in enumerate(dp_vals):
    ax.text(i - w/2, v + 0.02, f"{v:.2f}", ha="center", fontsize=9)
for i, v in enumerate(all_vals):
    ax.text(i + w/2, v + 0.02, f"{v:.2f}", ha="center", fontsize=9)
ax.set_xticks(x); ax.set_xticklabels(["accuracy", "recall\n(catching the\noverloaded node)", "F1"])
ax.set_ylim(0, 1.15)
ax.set_title("Detecting a truly-overloaded node from observable signals")
ax.legend(loc="upper right")
plt.savefig("fig_classifier.png")
plt.close()
print("wrote fig_classifier.png")
