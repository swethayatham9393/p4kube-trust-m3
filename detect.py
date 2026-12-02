#!/usr/bin/env python3
"""
detect.py  —  detection analysis for the clean-room trust dataset.

Question: can a truly-overloaded / adversary node be flagged from the signals an
observer sees alone (requests, share, probe success, probe latency), vs. adding
the fakeable reported load? And does the HEAVY backend make overload visible
where the light one hid it?

    python3 detect.py dataset.csv
Schema: the columns collector.py writes.
"""
import argparse
import warnings
import numpy as np
import pandas as pd
warnings.filterwarnings("ignore")
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import GroupKFold
from sklearn.metrics import f1_score, recall_score, accuracy_score

OBSERVED = ["requests_served", "conn_share", "resp_success", "resp_latency_ms"]
REPORTED = ["reported_cpu", "reported_mem"]
HONEST = ["baseline", "none"]      # the controller logs honest runs as attack_type "none"


def _prep(df):
    df = df.copy()
    for c in OBSERVED + REPORTED:
        if c in df:
            df[c] = pd.to_numeric(df[c], errors="coerce")
    if "resp_latency_ms" in df:                       # blank = failed probe = very slow
        df["resp_latency_ms"] = df["resp_latency_ms"].replace("", np.nan).fillna(10000.0)
    return df.fillna(0.0)


def _cv(df, label, feats):
    sub = df.dropna(subset=[label])
    if sub.empty:
        return dict(f1=float("nan"), recall=float("nan"), acc=float("nan"), n_pos=0)
    X, y, g = sub[feats].values, sub[label].astype(int).values, sub["run_id"].values
    if y.sum() in (0, len(y)) or len(np.unique(g)) < 2:
        return dict(f1=float("nan"), recall=float("nan"), acc=float("nan"), n_pos=int(y.sum()))
    gkf = GroupKFold(n_splits=min(5, len(np.unique(g))))
    yp = np.zeros_like(y)
    for tr, te in gkf.split(X, y, g):
        if y[tr].sum() == 0:
            continue
        clf = DecisionTreeClassifier(max_depth=4, class_weight="balanced", random_state=0)
        clf.fit(X[tr], y[tr])
        yp[te] = clf.predict(X[te])
    return dict(f1=f1_score(y, yp, zero_division=0), recall=recall_score(y, yp, zero_division=0),
                acc=accuracy_score(y, yp), n_pos=int(y.sum()))


def per_attack(df, label="is_adversary"):
    honest = df[df["attack_type"].isin(HONEST)]
    rows = []
    for atk in [a for a in ["under_report", "over_report", "mem_lie", "collude", "forge"]
                if a in set(df["attack_type"])]:
        pool = pd.concat([df[df["attack_type"] == atk], honest], ignore_index=True)
        obs = _cv(pool, label, OBSERVED)
        rep = _cv(pool, label, OBSERVED + REPORTED)
        adv = df[(df["attack_type"] == atk) & (df[label] == 1)]
        gap = (adv["reported_cpu"] - adv["real_cpu"]).mean() if len(adv) else float("nan")
        rows.append(dict(attack=atk, observed_f1=round(obs["f1"], 2),
                         reported_f1=round(rep["f1"], 2), report_gap=round(gap, 0),
                         adv_rows=obs["n_pos"]))
    return pd.DataFrame(rows)


def backend_compare(df, label="truly_overloaded"):
    rows = []
    for bk in [b for b in ["nginx", "cpu", "heavy"] if b in set(df.get("backend", pd.Series([])))]:
        sub = df[(df["backend"] == bk) & (df["attack_type"].isin(HONEST + ["under_report"]))]
        r = _cv(sub, label, OBSERVED)
        rows.append(dict(backend=bk, observed_f1=round(r["f1"], 2),
                         recall=round(r["recall"], 2), acc=round(r["acc"], 2), n_pos=r["n_pos"]))
    return pd.DataFrame(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--out", default=".")
    a = ap.parse_args()
    df = _prep(pd.read_csv(a.csv))
    print(f"{len(df)} rows | attacks={sorted(set(df['attack_type']))} "
          f"| backends={sorted(set(df.get('backend', pd.Series(['?']))))}\n")
    print("=== Per-attack detection F1 (adversary vs honest) ===")
    t = per_attack(df)
    print(t.to_string(index=False))
    bc = backend_compare(df)
    if len(bc):
        print("\n=== Observed-signal F1 by backend (truly_overloaded) ===")
        print(bc.to_string(index=False))
        print("\nHeavy backend should lift observed F1 far above the light one — overload now")
        print("shows up in resp_latency_ms, which is the whole point of the Watchdog defense.")
    t.to_csv(f"{a.out.rstrip('/')}/detection_per_attack.csv", index=False)


if __name__ == "__main__":
    main()
