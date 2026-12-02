#!/usr/bin/env python3
"""
ml_detect.py  —  ML detection on the clean-room trust dataset.

Question: can a model spot a misbehaving node from what an observer SEES
(traffic share, probe success, probe latency), without trusting what the node
REPORTS about itself?

Uses only defense == "none" rows (raw attacks, no defense changing traffic).

Two tasks (one row = one node in one run):
  Task 1 "liar"      : is this node lying about its load?  (telemetry attacks:
                       under_report, over_report, mem_lie, collude; + honest runs)
  Task 2 "affected"  : is this node behaving abnormally because of ANY attack,
                       including the forged packet?  (forge: the node it erased /
                       boosted is the affected one -- it is a victim, not a liar)

Feature sets compared:
  observed           : conn_share, resp_success, resp_latency_ms, lat_ratio
                       (lat_ratio = node latency / median latency of its run,
                        the same relative test the Watchdog uses)
  reported           : reported_cpu, reported_mem          (the node's own claim)
  observed+reported  : both

Models: decision tree, logistic regression, random forest, gradient boosting.
Validation: GroupKFold by run_id -- rows from one run never appear in both the
training and the test split, so a model cannot memorise a run.

    python3 ml_detect.py cleanroom_mlset.csv [more.csv ...] --out results/
"""
import argparse
import os
import warnings

import numpy as np
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, precision_score, recall_score
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

warnings.filterwarnings("ignore")

TELEMETRY = ["under_report", "over_report", "mem_lie", "collude"]
HONEST = ["none", "baseline"]
FEATS = {
    "observed": ["conn_share", "resp_success", "resp_latency_ms", "lat_ratio"],
    "reported": ["reported_cpu", "reported_mem"],
}
FEATS["observed+reported"] = FEATS["observed"] + FEATS["reported"]


def models():
    return {
        "decision_tree": DecisionTreeClassifier(max_depth=4, class_weight="balanced", random_state=0),
        "logistic_reg": make_pipeline(StandardScaler(),
                                      LogisticRegression(class_weight="balanced", max_iter=2000)),
        "random_forest": RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=0),
        "grad_boosting": GradientBoostingClassifier(random_state=0),
    }


def load(paths):
    df = pd.concat([pd.read_csv(p) for p in paths], ignore_index=True)
    if "defense" in df:
        df = df[df["defense"].astype(str) == "none"].copy()
    # make run ids unique across files
    df["run_key"] = df.groupby(["run_id", "attack_type", "n_requests", "rep"], dropna=False).ngroup()
    for c in ["conn_share", "resp_success", "resp_latency_ms", "reported_cpu", "reported_mem",
              "real_cpu", "requests_served", "is_adversary", "truly_overloaded"]:
        df[c] = pd.to_numeric(df[c], errors="coerce")
    df["resp_latency_ms"] = df["resp_latency_ms"].fillna(10000.0)   # failed probe = very slow
    med = df.groupby("run_key")["resp_latency_ms"].transform("median")
    df["lat_ratio"] = df["resp_latency_ms"] / med.replace(0, np.nan)
    df = df.fillna({"lat_ratio": 1.0, "resp_success": 0.0, "conn_share": 0.0})
    # labels
    adv = df["is_adversary"].fillna(0).astype(int)
    df["liar"] = ((adv == 1) & df["attack_type"].isin(TELEMETRY)).astype(int)
    df["affected"] = adv                                   # forge: the erased/boosted node
    return df


def evaluate(df, label, feats, rows_mask):
    sub = df[rows_mask].reset_index(drop=True)
    X, y, g = sub[feats].values, sub[label].values, sub["run_key"].values
    n_groups = len(np.unique(g))
    out = []
    if y.sum() == 0 or n_groups < 3:
        return out, sub, {}
    folds = GroupKFold(n_splits=min(5, n_groups))
    preds = {}
    for name, model in models().items():
        yp = np.zeros_like(y)
        for tr, te in folds.split(X, y, g):
            if len(np.unique(y[tr])) < 2:
                continue
            m = model.fit(X[tr], y[tr])
            yp[te] = m.predict(X[te])
        preds[name] = yp
        out.append(dict(model=name, precision=precision_score(y, yp, zero_division=0),
                        recall=recall_score(y, yp, zero_division=0), f1=f1_score(y, yp, zero_division=0)))
    return out, sub, preds


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv", nargs="+")
    ap.add_argument("--out", default="ml_results")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    df = load(a.csv)
    print(f"{len(df)} node-rows from {df['run_key'].nunique()} undefended runs | "
          f"attacks: {df.groupby('attack_type')['run_key'].nunique().to_dict()}\n")

    tasks = {
        "liar": df["attack_type"].isin(TELEMETRY + HONEST),
        "affected": df["attack_type"].notna(),
    }
    summary, per_attack = [], []
    for task, mask in tasks.items():
        for fs, feats in FEATS.items():
            res, sub, preds = evaluate(df, task, feats, mask)
            for r in res:
                summary.append(dict(task=task, features=fs, **r))
            # recall per attack type (how many of that attack's bad nodes were caught)
            for name, yp in preds.items():
                for atk, grp in sub.groupby("attack_type"):
                    pos = grp[task] == 1
                    if pos.sum():
                        per_attack.append(dict(task=task, features=fs, model=name, attack=atk,
                                               recall=float((yp[grp.index][pos.values] == 1).mean()),
                                               bad_nodes=int(pos.sum())))
    S = pd.DataFrame(summary).round(3)
    P = pd.DataFrame(per_attack).round(3)
    S.to_csv(f"{a.out}/ml_summary.csv", index=False)
    P.to_csv(f"{a.out}/ml_recall_per_attack.csv", index=False)

    for task in tasks:
        print(f"=== Task: {task} — F1 by feature set (rows) and model (columns) ===")
        t = S[S.task == task].pivot(index="features", columns="model", values="f1")
        print(t.reindex(["observed", "reported", "observed+reported"]).to_string(), "\n")
        print(f"--- {task}: recall per attack, random forest ---")
        p = P[(P.task == task) & (P.model == "random_forest")].pivot(index="attack", columns="features", values="recall")
        print(p.to_string(), "\n")

    # which observed signals matter (random forest, permutation importance, task liar)
    sub = df[tasks["liar"]]
    if sub["liar"].sum():
        rf = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=0)
        f = FEATS["observed+reported"]
        rf.fit(sub[f].values, sub["liar"].values)
        imp = permutation_importance(rf, sub[f].values, sub["liar"].values, n_repeats=20, random_state=0)
        I = pd.DataFrame(dict(feature=f, importance=imp.importances_mean)).sort_values("importance", ascending=False).round(3)
        I.to_csv(f"{a.out}/ml_feature_importance.csv", index=False)
        print("=== Feature importance (task liar, random forest, all features) ===")
        print(I.to_string(index=False))
    print(f"\nwrote {a.out}/ml_summary.csv, ml_recall_per_attack.csv, ml_feature_importance.csv")


if __name__ == "__main__":
    main()
