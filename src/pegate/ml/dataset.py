"""Load, validate and deduplicate the PE malware dataset.

Every row we drop is counted in the returned report, so README numbers are
traceable to code rather than hand-written.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

from pegate.features import FEATURE_COLUMNS, STRUCTURAL_GROUP_COLUMNS, TARGET

DEFAULT_DATASET = Path("data/raw/Malware_Classification.csv")
TRAILING_COLUMN = "Unnamed: 57"  # artefact of a trailing comma in every CSV line


def _feature_hash(df: pd.DataFrame, columns) -> pd.Series:
    return pd.util.hash_pandas_object(df[list(columns)], index=False)


def clean(raw: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    """Return (clean frame with FEATURE_COLUMNS + TARGET, audit report)."""
    df = raw.copy()
    n_raw = len(df)

    features = df[list(FEATURE_COLUMNS)].apply(pd.to_numeric, errors="coerce")
    label = pd.to_numeric(df["legitimate"], errors="coerce")
    shifted = df[TRAILING_COLUMN].notna() if TRAILING_COLUMN in df else False
    malformed = features.isna().any(axis=1) | ~label.isin([0, 1]) | shifted

    # Remap: malware is the positive class everywhere downstream.
    df = features.assign(**{TARGET: (label == 0).astype("int8")})
    df["md5"] = raw["md5"]
    df = df[~malformed]

    md5_dups = int(df["md5"].duplicated().sum())

    key = _feature_hash(df, FEATURE_COLUMNS)
    dup_rate_before = float(key.duplicated().mean())
    labels_per_vector = df.groupby(key)[TARGET].nunique()
    conflicting_keys = labels_per_vector[labels_per_vector > 1].index
    conflicting = key.isin(conflicting_keys)
    n_conflicting = int(conflicting.sum())
    df, key = df[~conflicting], key[~conflicting]

    exact_dups = key.duplicated()
    n_exact_dups = int(exact_dups.sum())
    df = df[~exact_dups].drop(columns="md5").reset_index(drop=True)

    def balance(s: pd.Series) -> dict:
        return {"malware": int((s == 1).sum()), "benign": int((s == 0).sum())}

    report = {
        "rows_raw": n_raw,
        "class_balance_raw": balance((label == 0).astype(int)[~label.isna()]),
        "rows_malformed_dropped": int(malformed.sum()),
        "duplicate_md5_rows": md5_dups,
        "rows_conflicting_label_dropped": n_conflicting,
        "conflicting_label_groups": int(len(conflicting_keys)),
        "exact_duplicate_feature_rows_dropped": n_exact_dups,
        "rows_clean": len(df),
        "class_balance_clean": balance(df[TARGET]),
    }
    report["duplicate_rate_before"] = dup_rate_before
    report["duplicate_rate_after"] = float(_feature_hash(df, FEATURE_COLUMNS).duplicated().mean())
    return df, report


def load_raw(path: Path = DEFAULT_DATASET) -> pd.DataFrame:
    if not path.exists():
        raise FileNotFoundError(f"{path} missing; run `python scripts/fetch_dataset.py` first")
    return pd.read_csv(path, low_memory=False, dtype=str)


def structural_groups(df: pd.DataFrame) -> np.ndarray:
    """Integer group id per row from the coarse structural signature."""
    return pd.factorize(_feature_hash(df, STRUCTURAL_GROUP_COLUMNS))[0]


def holdout_split(df: pd.DataFrame, seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    """Grouped, stratified 80/20 split (first fold of a 5-fold StratifiedGroupKFold).

    Single source of truth: training, drift statistics and policy evaluation all use it.
    """
    groups = structural_groups(df)
    outer = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    train_idx, test_idx = next(outer.split(df, df[TARGET], groups))
    if set(groups[train_idx]) & set(groups[test_idx]):
        raise RuntimeError("group leakage between train and test split")
    return train_idx, test_idx
