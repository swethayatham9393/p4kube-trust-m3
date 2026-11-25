# Dataset

The collected data lives in two CSVs (added as experiment runs complete):

- `dataset_ext_pernode.csv` — one row per node per run (the ML table): what the
  switch can observe for each node, plus the reported load (fakeable) and the
  ground-truth `truly_overloaded` label.
- `dataset_ext_summary.csv` — one row per run (fairness, throughput, latency,
  how much traffic the adversary kept).

Column-by-column descriptions are in
`../docs/M3_Dataset_Description_Swetha_Yerramasu.pdf`.

The data is produced by `build_dataset_ext.py`; see `HOW_TO_RUN_ATTACKS.md` for
the exact plugin command and grid behind each attack type.
