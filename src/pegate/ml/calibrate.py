"""Drift statistics + policy threshold evaluation, without retraining.

    python -m pegate.ml.calibrate

1. Rebuilds the exact M1 grouped training split and writes models/drift_stats.json
   (SHA-256 pinned into manifest.json).
2. Scores the hold-out split with the *existing* verified model, attaches drift
   flags, and tabulates ALLOW / MANUAL_REVIEW / QUARANTINE rates per class for a
   grid of thresholds -> reports/policy_eval.{md,json}.
3. Reports modern-toolchain coverage: how many training rows carry VS2022+ linker
   versions (MinorLinkerVersion >= 38) and whether such builds will be drift-flagged.

Recalibrating for modern toolchains means retraining on a dataset that contains them
(e.g. scripts/extract_corpus.py over recent binaries, then `pegate.ml.train --data`).
Drift statistics are only ever computed from the dataset the model was trained on:
`--data` must match the manifest's dataset_sha256, or calibration is refused, because
"teaching" the drift check values the model never saw would silence the very flags
that send unfamiliar files to review. The policy itself is untouched, so drift can
still only raise a verdict (test_drift_only_ever_raises_severity).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np

from pegate.features import FEATURE_COLUMNS, TARGET
from pegate.ml import artifact, drift
from pegate.ml.dataset import DEFAULT_DATASET, clean, holdout_split, load_raw
from pegate.policy import ALLOW, MANUAL_REVIEW, QUARANTINE, Policy

MODERN_MINOR_LINKER = 38  # MSVC 14.38 = Visual Studio 2022 17.8
REVIEW_GRID = (0.05, 0.10, 0.20, 0.30, 0.50)
QUARANTINE_GRID = (0.80, 0.90, 0.95)


def evaluate(proba: np.ndarray, drifted: np.ndarray, y: np.ndarray) -> list[dict]:
    rows = []
    for q in QUARANTINE_GRID:
        for r in REVIEW_GRID:
            policy = Policy(r, q)
            verdicts = np.array([policy.decide(p, d) for p, d in zip(proba, drifted)])
            row = {"review_threshold": r, "quarantine_threshold": q}
            for cls, name in ((1, "malware"), (0, "benign")):
                v = verdicts[y == cls]
                for verdict in (ALLOW, MANUAL_REVIEW, QUARANTINE):
                    row[f"{name}_{verdict.lower()}"] = float((v == verdict).mean())
            row["review_load"] = float((verdicts == MANUAL_REVIEW).mean())
            rows.append(row)
    return rows


def check_same_dataset(manifest: dict, data: Path) -> None:
    trained_on, given = manifest.get("dataset_sha256"), artifact.sha256_file(data)
    if trained_on != given:
        raise SystemExit(f"refusing to calibrate: {data} (sha256 {given}) is not the dataset this model was "
                         f"trained on ({trained_on}). Retrain first: python -m pegate.ml.train --data {data}")


def toolchain_coverage(train) -> dict:
    """Training rows per modern MSVC 14.x minor linker version, and whether VS2022 builds get drift-flagged.
    The flag itself looks at MinorLinkerVersion alone (any linker), exactly as drift.flags does."""
    msvc = train[(train["MajorLinkerVersion"] == 14) & (train["MinorLinkerVersion"] >= MODERN_MINOR_LINKER)]
    counts = msvc["MinorLinkerVersion"].value_counts().sort_index()
    n_vs2022 = int((train["MinorLinkerVersion"] == MODERN_MINOR_LINKER).sum())
    return {"msvc14_minor_linker_ge_38": {str(int(k)): int(v) for k, v in counts.items()},
            "rows_minor_linker_38": n_vs2022, "rare_below": drift.RARE_BELOW,
            "vs2022_builds_drift_flagged": n_vs2022 < drift.RARE_BELOW}


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", type=Path, default=DEFAULT_DATASET)
    ap.add_argument("--models-dir", type=Path, default=Path("models"))
    ap.add_argument("--reports-dir", type=Path, default=Path("reports"))
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args(argv)

    model, manifest = artifact.load(args.models_dir)
    check_same_dataset(manifest, args.data)
    df, _ = clean(load_raw(args.data))
    train_idx, test_idx = holdout_split(df, args.seed)
    stats = drift.compute_stats(df.iloc[train_idx])
    digest = drift.write_stats(stats, args.models_dir)
    print(f"drift_stats.json from {len(train_idx):,} training rows, sha256 {digest}")
    coverage = toolchain_coverage(df.iloc[train_idx])
    test = df.iloc[test_idx]
    proba = model.predict_proba(test[list(FEATURE_COLUMNS)].astype("float64"))[:, 1]
    flag_lists = [drift.flags(row, stats) for row in test[list(FEATURE_COLUMNS)].to_dict("records")]
    drifted = np.array([bool(f) for f in flag_lists])
    y = test[TARGET].to_numpy()

    flag_counts: dict[str, int] = {}
    for fl in flag_lists:
        for f in fl:
            flag_counts[f["feature"]] = flag_counts.get(f["feature"], 0) + 1

    report = {
        "model": {"name": manifest["model_name"], "sha256": manifest["sha256"]},
        "drift_stats_sha256": digest,
        "holdout_rows": len(test_idx),
        "holdout_drift_rate": {"all": float(drifted.mean()), "malware": float(drifted[y == 1].mean()),
                               "benign": float(drifted[y == 0].mean())},
        "holdout_drift_flags_by_feature": dict(sorted(flag_counts.items(), key=lambda kv: -kv[1])),
        "grid": evaluate(proba, drifted, y),
        "modern_toolchain_coverage": coverage,
    }
    args.reports_dir.mkdir(exist_ok=True)
    (args.reports_dir / "policy_eval.json").write_text(json.dumps(report, indent=2))

    d = report["holdout_drift_rate"]
    lines = [
        "# Policy evaluation on grouped hold-out (generated by `python -m pegate.ml.calibrate`)",
        "",
        f"Model {manifest['model_name']} `{manifest['sha256'][:12]}`; {len(test_idx):,} hold-out rows.",
        f"Hold-out rows with >= 1 drift flag vs training split: {d['all']:.2%} "
        f"(malware {d['malware']:.2%}, benign {d['benign']:.2%}).",
        "",
        "Rates are fractions of each class. `malware_allow` = missed malware; "
        "`benign_quarantine` = benign files blocked outright.",
        "",
        "| review | quarantine | malware ALLOW | malware REVIEW | malware QUAR | benign ALLOW "
        "| benign REVIEW | benign QUAR | review load |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for g in report["grid"]:
        lines.append(
            f"| {g['review_threshold']:.2f} | {g['quarantine_threshold']:.2f} | {g['malware_allow']:.2%} "
            f"| {g['malware_manual_review']:.2%} | {g['malware_quarantine']:.2%} | {g['benign_allow']:.2%} "
            f"| {g['benign_manual_review']:.2%} | {g['benign_quarantine']:.2%} | {g['review_load']:.2%} |")
    lines += [
        "",
        "## Modern toolchain coverage (training split)",
        "",
        f"Rows with MinorLinkerVersion = {MODERN_MINOR_LINKER} (VS2022): {coverage['rows_minor_linker_38']} "
        f"(drift flag fires below {coverage['rare_below']}). VS2022 builds drift-flagged: "
        f"**{'yes' if coverage['vs2022_builds_drift_flagged'] else 'no'}**. "
        f"MSVC 14.x builds with minor >= {MODERN_MINOR_LINKER}: {coverage['msvc14_minor_linker_ge_38'] or 'none'}.",
    ]
    (args.reports_dir / "policy_eval.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
