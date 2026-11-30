import json
import shutil

import pandas as pd
import pytest

from pegate.features import FEATURE_COLUMNS
from pegate.ml import artifact, drift


def stats_for(values: dict[str, list[float]]):
    rows = len(next(iter(values.values())))
    df = pd.DataFrame({c: values.get(c, [0.0] * rows) for c in FEATURE_COLUMNS})
    return drift.compute_stats(df)


def test_rare_discrete_value_flagged():
    s = stats_for({"MinorLinkerVersion": [0.0] * 100 + [38.0] * 5})
    f = dict.fromkeys(FEATURE_COLUMNS, 0.0) | {"MinorLinkerVersion": 38.0}
    [flag] = drift.flags(f, s)
    assert flag["feature"] == "MinorLinkerVersion" and flag["flag"] == "rare_value"
    assert flag["train_rows_with_value"] == 5


def test_common_value_not_flagged():
    s = stats_for({"MinorLinkerVersion": [0.0] * 100})
    assert drift.flags(dict.fromkeys(FEATURE_COLUMNS, 0.0), s) == []


def test_out_of_range_continuous_flagged():
    s = stats_for({"SectionsMaxEntropy": [1.0] * 60 + [7.0] * 60})
    f = dict.fromkeys(FEATURE_COLUMNS, 0.0) | {"SectionsMaxEntropy": 7.9}
    [flag] = [x for x in drift.flags(f, s) if x["feature"] == "SectionsMaxEntropy"]
    assert flag["flag"] == "out_of_range" and flag["train_max"] == 7.0


def test_stats_pinned_and_tamper_detected(tiny_models_dir, tmp_path):
    d = tmp_path / "m"
    shutil.copytree(tiny_models_dir, d)
    _, manifest = artifact.load(d)
    assert drift.load_stats(d, manifest)["rows"] > 0
    stats = json.loads((d / drift.STATS_FILE).read_text())
    stats["rare_below"] = 0  # attacker tries to silence drift flags
    (d / drift.STATS_FILE).write_text(json.dumps(stats))
    with pytest.raises(artifact.ArtifactIntegrityError):
        drift.load_stats(d, manifest)


def test_missing_pin_refused(tiny_models_dir):
    with pytest.raises(artifact.ArtifactIntegrityError):
        drift.load_stats(tiny_models_dir, {"sha256": "x"})
