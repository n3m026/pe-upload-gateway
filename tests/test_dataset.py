"""Cleaning rules on a tiny hand-built frame (unit fixture, not used for metrics)."""

import numpy as np
import pandas as pd

from pegate.features import FEATURE_COLUMNS, TARGET
from pegate.ml.dataset import clean, structural_groups


def make_raw(rows):
    """rows: list of (feature_value, legitimate, md5). All 54 features = feature_value."""
    data = {c: [str(v) for v, _, _ in rows] for c in FEATURE_COLUMNS}
    data["legitimate"] = [str(l) for _, l, _ in rows]
    data["md5"] = [m for _, _, m in rows]
    data["Unnamed: 57"] = pd.Series([None] * len(rows), dtype=object)  # str-typed like read_csv(dtype=str)
    return pd.DataFrame(data)


def test_label_remap_malware_is_positive():
    df, _ = clean(make_raw([(1, 0, "a"), (2, 1, "b")]))
    assert df.loc[df["Machine"] == 1, TARGET].item() == 1  # legitimate=0 -> malware
    assert df.loc[df["Machine"] == 2, TARGET].item() == 0


def test_exact_duplicates_dropped_and_counted():
    df, rep = clean(make_raw([(1, 0, "a"), (1, 0, "a"), (1, 0, "c"), (2, 1, "d")]))
    assert len(df) == 2
    assert rep["exact_duplicate_feature_rows_dropped"] == 2
    assert rep["duplicate_md5_rows"] == 1
    assert rep["duplicate_rate_before"] == 0.5
    assert rep["duplicate_rate_after"] == 0.0


def test_conflicting_labels_dropped_entirely():
    df, rep = clean(make_raw([(1, 0, "a"), (1, 1, "b"), (2, 1, "c")]))
    assert list(df["Machine"]) == [2]
    assert rep["rows_conflicting_label_dropped"] == 2
    assert rep["conflicting_label_groups"] == 1


def test_malformed_rows_dropped():
    raw = make_raw([(1, 0, "a"), (2, 1, "b"), (3, 0, "c"), (4, 1, "d")])
    raw.loc[0, "SizeOfCode"] = "pdf.exe"      # non-numeric (column shift)
    raw.loc[1, "Unnamed: 57"] = "0"           # trailing overflow column filled
    raw.loc[2, "legitimate"] = "7"            # invalid label
    df, rep = clean(raw)
    assert list(df["Machine"]) == [4]
    assert rep["rows_malformed_dropped"] == 3


def test_structural_groups_share_signature():
    df, _ = clean(make_raw([(1, 0, "a"), (2, 1, "b")]))
    df = pd.concat([df, df.assign(SectionsMeanEntropy=9.0)], ignore_index=True)  # same signature, diff entropy
    g = structural_groups(df)
    assert g[0] == g[2] and g[1] == g[3] and g[0] != g[1]
