"""Benchmark 5 classifiers fairly and export the winner with an integrity manifest.

    python -m pegate.ml.train

Protocol (all numbers in reports/ come from this script):
  1. Clean + deduplicate (pegate.ml.dataset.clean).
  2. Grouped, stratified 80/20 hold-out split on a structural signature, so
     rebuilds of the same binary never straddle train/test.
  3. 5-fold StratifiedGroupKFold CV on the training part; model selected by
     mean CV PR-AUC. The hold-out test set is never used for selection.
  4. Every model refit on the full training part and scored once on hold-out.
  5. Single-file inference latency (p50/p95/p99) and batch throughput.
  6. Protocol comparison for RandomForest: v1-style random split on duplicated
     data vs dedup random split vs dedup grouped split.
Malware (is_malware=1) is the positive class for every metric.
"""

from __future__ import annotations

import argparse
import json
import platform
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
import xgboost
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold, cross_validate, train_test_split
from sklearn.neighbors import KNeighborsClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC
from xgboost import XGBClassifier

from pegate.features import FEATURE_COLUMNS, TARGET
from pegate.ml import artifact
from pegate.ml import drift
from pegate.ml.dataset import DEFAULT_DATASET, TRAILING_COLUMN, clean, holdout_split, load_raw, structural_groups

CV_SCORING = ("precision", "recall", "f1", "roc_auc", "average_precision")


def build_models(seed: int) -> dict[str, Pipeline]:
    """Every model gets the same StandardScaler-in-Pipeline treatment (no leakage)."""
    def pipe(clf):
        return Pipeline([("scaler", StandardScaler()), ("clf", clf)])

    return {
        "RandomForest": pipe(RandomForestClassifier(n_estimators=300, n_jobs=-1, random_state=seed)),
        "XGBoost": pipe(XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1,
                                      tree_method="hist", n_jobs=-1, random_state=seed,
                                      eval_metric="logloss")),
        "KNN": pipe(KNeighborsClassifier(n_neighbors=5, n_jobs=-1)),
        "LogisticRegression": pipe(LogisticRegression(max_iter=5000, random_state=seed)),
        "LinearSVC": pipe(LinearSVC(max_iter=20000, random_state=seed)),
    }


def score(model, X) -> np.ndarray:
    """Continuous malware score for ROC/PR curves (LinearSVC has no predict_proba)."""
    if hasattr(model, "predict_proba"):
        return model.predict_proba(X)[:, 1]
    return model.decision_function(X)


def holdout_metrics(model, X, y) -> dict:
    y_pred = model.predict(X)
    s = score(model, X)
    tn, fp, fn, tp = confusion_matrix(y, y_pred, labels=[0, 1]).ravel()
    return {
        "accuracy": accuracy_score(y, y_pred),
        "precision": precision_score(y, y_pred),
        "recall": recall_score(y, y_pred),
        "f1": f1_score(y, y_pred),
        "roc_auc": roc_auc_score(y, s),
        "pr_auc": average_precision_score(y, s),
        "false_positive_rate": fp / (fp + tn),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def latency(model, X: pd.DataFrame, n: int, seed: int) -> dict:
    """Per-file latency mirrors the gateway: one upload -> one predict_proba call."""
    rows = X.sample(n=min(n, len(X)), random_state=seed)
    for i in range(20):  # warm-up
        score(model, rows.iloc[[i]])
    times = []
    for i in range(len(rows)):
        t0 = time.perf_counter()
        score(model, rows.iloc[[i]])
        times.append((time.perf_counter() - t0) * 1000)
    t0 = time.perf_counter()
    score(model, X)
    batch_s = time.perf_counter() - t0
    p50, p95, p99 = np.percentile(times, [50, 95, 99])
    return {"single_ms_p50": p50, "single_ms_p95": p95, "single_ms_p99": p99,
            "single_samples": len(times), "batch_rows_per_s": len(X) / batch_s}


def protocol_comparison(raw_numeric: pd.DataFrame, X, y, train_idx, test_idx, seed) -> dict:
    """Show how much of v1's headline number came from duplicates + random splitting."""
    def rf():
        return build_models(seed)["RandomForest"]

    out = {}
    Xr, yr = raw_numeric[list(FEATURE_COLUMNS)], raw_numeric[TARGET]
    a_tr, a_te, b_tr, b_te = train_test_split(Xr, yr, test_size=0.2, stratify=yr, random_state=seed)
    out["v1_style_random_split_with_duplicates"] = holdout_metrics(rf().fit(a_tr, b_tr), a_te, b_te)
    a_tr, a_te, b_tr, b_te = train_test_split(X, y, test_size=0.2, stratify=y, random_state=seed)
    out["dedup_random_split"] = holdout_metrics(rf().fit(a_tr, b_tr), a_te, b_te)
    m = rf().fit(X.iloc[train_idx], y.iloc[train_idx])
    out["dedup_grouped_split"] = holdout_metrics(m, X.iloc[test_idx], y.iloc[test_idx])
    return out


def write_markdown(path: Path, rep: dict) -> None:
    d = rep["dataset"]
    lines = [
        "# Benchmark report (generated by `python -m pegate.ml.train`, do not edit)",
        "",
        f"Generated {rep['generated_at']} on {rep['environment']['platform']} "
        f"(Python {rep['environment']['python']}). Positive class = malware.",
        "",
        "## Dataset audit",
        "",
        "| Step | Rows |",
        "|---|---:|",
        f"| Raw rows | {d['rows_raw']:,} |",
        f"| Malformed rows dropped | {d['rows_malformed_dropped']:,} |",
        f"| Rows in label-conflicting duplicate groups dropped ({d['conflicting_label_groups']} groups) "
        f"| {d['rows_conflicting_label_dropped']:,} |",
        f"| Exact duplicate feature vectors dropped | {d['exact_duplicate_feature_rows_dropped']:,} |",
        f"| **Clean rows** | **{d['rows_clean']:,}** |",
        "",
        f"Duplicate rate (identical 54-feature vectors): **{d['duplicate_rate_before']:.2%}** before, "
        f"**{d['duplicate_rate_after']:.2%}** after. Duplicate md5 rows: {d['duplicate_md5_rows']:,}.",
        f"Class balance raw: {d['class_balance_raw']} -> clean: {d['class_balance_clean']}.",
        "",
        f"Split: grouped hold-out, train {rep['split']['train_rows']:,} / test {rep['split']['test_rows']:,} "
        f"rows, {rep['split']['groups']:,} structural groups, 0 groups shared.",
        "",
        "## 5-fold grouped CV on training split (mean +/- std)",
        "",
        "| Model | Precision | Recall | F1 | ROC-AUC | PR-AUC |",
        "|---|---|---|---|---|---|",
    ]
    for name, cv in rep["cv"].items():
        cells = [f"{cv[k]['mean']:.4f} +/- {cv[k]['std']:.4f}" for k in CV_SCORING]
        lines.append(f"| {name} | " + " | ".join(cells) + " |")
    lines += [
        "",
        f"Selected by mean CV PR-AUC: **{rep['selected_model']}**",
        "",
        "## Hold-out test set (scored once)",
        "",
        "| Model | Acc | Precision | Recall | F1 | ROC-AUC | PR-AUC | FPR | TN / FP / FN / TP |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for name, m in rep["holdout"].items():
        cm = m["confusion_matrix"]
        lines.append(
            f"| {name} | {m['accuracy']:.4f} | {m['precision']:.4f} | {m['recall']:.4f} | {m['f1']:.4f} "
            f"| {m['roc_auc']:.4f} | {m['pr_auc']:.4f} | {m['false_positive_rate']:.4f} "
            f"| {cm['tn']} / {cm['fp']} / {cm['fn']} / {cm['tp']} |"
        )
    lines += [
        "",
        "## Inference latency (single file, predict_proba incl. scaler)",
        "",
        "| Model | p50 ms | p95 ms | p99 ms | Batch rows/s |",
        "|---|---|---|---|---|",
    ]
    for name, l in rep["latency"].items():
        lines.append(f"| {name} | {l['single_ms_p50']:.2f} | {l['single_ms_p95']:.2f} "
                     f"| {l['single_ms_p99']:.2f} | {l['batch_rows_per_s']:,.0f} |")
    lines += [
        "",
        "## Evaluation protocol comparison (RandomForest)",
        "",
        "| Protocol | Acc | Precision | Recall | F1 | PR-AUC | FPR |",
        "|---|---|---|---|---|---|---|",
    ]
    for name, m in rep["protocol_comparison"].items():
        lines.append(f"| {name} | {m['accuracy']:.4f} | {m['precision']:.4f} | {m['recall']:.4f} "
                     f"| {m['f1']:.4f} | {m['pr_auc']:.4f} | {m['false_positive_rate']:.4f} |")
    path.write_text("\n".join(lines) + "\n")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", type=Path, default=DEFAULT_DATASET)
    ap.add_argument("--models-dir", type=Path, default=Path("models"))
    ap.add_argument("--reports-dir", type=Path, default=Path("reports"))
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument("--latency-samples", type=int, default=1000)
    args = ap.parse_args(argv)

    raw = load_raw(args.data)
    df, data_report = clean(raw)
    print(json.dumps(data_report, indent=2))

    X = df[list(FEATURE_COLUMNS)].astype("float64")
    y = df[TARGET].astype(int)
    groups = structural_groups(df)
    train_idx, test_idx = holdout_split(df, args.seed)
    X_tr, y_tr, g_tr = X.iloc[train_idx], y.iloc[train_idx], groups[train_idx]
    X_te, y_te = X.iloc[test_idx], y.iloc[test_idx]

    inner = StratifiedGroupKFold(n_splits=args.folds, shuffle=True, random_state=args.seed)
    cv_report, holdout, lat, fitted = {}, {}, {}, {}
    for name, model in build_models(args.seed).items():
        t0 = time.perf_counter()
        res = cross_validate(model, X_tr, y_tr, groups=g_tr, cv=inner, scoring=list(CV_SCORING))
        cv_report[name] = {k: {"mean": float(np.mean(res[f"test_{k}"])),
                               "std": float(np.std(res[f"test_{k}"]))} for k in CV_SCORING}
        fitted[name] = model.fit(X_tr, y_tr)
        holdout[name] = holdout_metrics(fitted[name], X_te, y_te)
        lat[name] = latency(fitted[name], X_te, args.latency_samples, args.seed)
        print(f"{name}: CV PR-AUC {cv_report[name]['average_precision']['mean']:.4f}, "
              f"hold-out F1 {holdout[name]['f1']:.4f} ({time.perf_counter() - t0:.0f}s)")

    selected = max(cv_report, key=lambda n: (cv_report[n]["average_precision"]["mean"],
                                             cv_report[n]["f1"]["mean"]))

    # Same cleaning minus dedup, for the v1-style comparison row.
    numeric = raw[list(FEATURE_COLUMNS)].apply(pd.to_numeric, errors="coerce")
    label = pd.to_numeric(raw["legitimate"], errors="coerce")
    trailing = raw[TRAILING_COLUMN].isna() if TRAILING_COLUMN in raw else True  # absent in corpus CSVs
    ok = numeric.notna().all(axis=1) & label.isin([0, 1]) & trailing
    raw_numeric = numeric[ok].assign(**{TARGET: (label[ok] == 0).astype(int)})
    protocols = protocol_comparison(raw_numeric, X, y, train_idx, test_idx, args.seed)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "environment": {"python": platform.python_version(), "platform": platform.platform(),
                        "processor": platform.processor(), "sklearn": sklearn.__version__,
                        "xgboost": xgboost.__version__},
        "dataset_sha256": artifact.sha256_file(args.data),
        "dataset": data_report,
        "split": {"train_rows": len(train_idx), "test_rows": len(test_idx),
                  "groups": int(len(np.unique(groups))), "seed": args.seed, "cv_folds": args.folds},
        "cv": cv_report,
        "selected_model": selected,
        "holdout": holdout,
        "latency": lat,
        "protocol_comparison": protocols,
    }
    args.reports_dir.mkdir(parents=True, exist_ok=True)
    (args.reports_dir / "benchmark.json").write_text(json.dumps(report, indent=2, default=float))
    write_markdown(args.reports_dir / "benchmark.md", report)

    manifest = artifact.save(fitted[selected], args.models_dir, {
        "model_name": selected,
        "feature_columns": list(FEATURE_COLUMNS),
        "positive_class": "malware",
        "decision_threshold": 0.5,
        "dataset_sha256": report["dataset_sha256"],
        "holdout_metrics": holdout[selected],
        "sklearn": sklearn.__version__,
        "xgboost": xgboost.__version__,
        "created_at": report["generated_at"],
    })
    drift.write_stats(drift.compute_stats(df.iloc[train_idx]), args.models_dir)
    print(f"selected {selected}; artifact sha256 {manifest['sha256']}")


if __name__ == "__main__":
    main()
