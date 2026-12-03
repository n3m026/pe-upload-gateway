"""Retraining path for modern toolchains: corpus CSV -> clean(); calibration guard; coverage report."""

import subprocess
import sys
from pathlib import Path

import pandas as pd
import pytest

from pe_builder import build_pe
from pegate.features import FEATURE_COLUMNS
from pegate.ml import calibrate, drift
from pegate.ml.dataset import clean, load_raw

ROOT = Path(__file__).parent.parent


def test_corpus_csv_feeds_the_training_pipeline(tmp_path):
    for label in ("benign", "malware"):
        (tmp_path / label).mkdir()
    (tmp_path / "benign" / "a.exe").write_bytes(build_pe())
    (tmp_path / "benign" / "b.dll").write_bytes(build_pe(pe32plus=True))
    (tmp_path / "malware" / "c.exe").write_bytes(build_pe(with_imports=True))
    (tmp_path / "malware" / "notes.txt").write_bytes(b"not a PE")
    out = tmp_path / "modern.csv"
    run = subprocess.run([sys.executable, str(ROOT / "scripts" / "extract_corpus.py"), "--benign",
                          str(tmp_path / "benign"), "--malware", str(tmp_path / "malware"), "--out", str(out)],
                         capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stderr
    assert "skipped {'not_pe': 1}" in run.stdout
    df, report = clean(load_raw(out))
    assert len(df) == 3 and report["rows_malformed_dropped"] == 0
    assert df["is_malware"].tolist() == [0, 0, 1]  # benign folders first; legitimate=1 -> is_malware=0


def test_calibration_refuses_a_dataset_the_model_was_not_trained_on(tmp_path):
    data = tmp_path / "other.csv"
    data.write_text("md5,legitimate\n")
    with pytest.raises(SystemExit, match="not the dataset this model was trained on"):
        calibrate.check_same_dataset({"dataset_sha256": "0" * 64}, data)


def test_toolchain_coverage_reports_when_vs2022_stops_being_rare():
    old = pd.DataFrame({"MajorLinkerVersion": 14.0, "MinorLinkerVersion": [0.0] * 100 + [38.0] * 5})
    modern = pd.DataFrame({"MajorLinkerVersion": [14.0] * 500 + [2.0] * 60,
                           "MinorLinkerVersion": [0.0] * 100 + [38.0] * 400 + [41.0] * 60})
    assert calibrate.toolchain_coverage(old)["vs2022_builds_drift_flagged"] is True
    cov = calibrate.toolchain_coverage(modern)
    assert cov["vs2022_builds_drift_flagged"] is False
    assert cov["msvc14_minor_linker_ge_38"] == {"38": 400}  # 41 here came from a non-MSVC linker (major 2)
    # and the drift check agrees once the stats come from that data
    f = dict.fromkeys(FEATURE_COLUMNS, 0.0) | {"MinorLinkerVersion": 38.0}
    stats = drift.compute_stats(pd.DataFrame({c: modern["MinorLinkerVersion"] if c == "MinorLinkerVersion"
                                              else 0.0 for c in FEATURE_COLUMNS}))
    assert drift.flags(f, stats) == []
