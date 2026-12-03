"""One-off, offline conversion of a legacy models/model.joblib into the pickle-free format.

    python scripts/migrate_joblib_model.py [--models-dir models]

Verifies the legacy pickle against its manifest hash *before* unpickling it (it is
our own training output), re-exports booster + scaler as JSON via
pegate.ml.artifact.save (keeping every other manifest field, incl. the drift-stats
pin), then proves the new artifact predicts identically on 2,000 rows spanning the
training ranges. The gateway itself never imports joblib. Delete model.joblib after.
"""

from __future__ import annotations

import argparse
import hmac
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from pegate.features import FEATURE_COLUMNS
from pegate.ml import artifact


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--models-dir", type=Path, default=Path("models"))
    d = ap.parse_args().models_dir

    legacy, manifest_path = d / artifact.LEGACY_PICKLE, d / artifact.MANIFEST_FILE
    old = json.loads(manifest_path.read_text())
    if old.get("model_file") != artifact.LEGACY_PICKLE:
        sys.exit(f"{manifest_path} does not describe a legacy joblib model; nothing to migrate")
    if not hmac.compare_digest(artifact.sha256_file(legacy), old["sha256"]):
        sys.exit(f"{legacy}: hash does not match manifest; refusing to unpickle")
    pipeline = joblib.load(legacy)  # nosec B301: our own training output, hash-verified above

    meta = {k: v for k, v in old.items() if k not in ("model_file", "sha256", "scaler_sha256")}
    manifest = artifact.save(pipeline, d, meta)
    model, _ = artifact.load(d)

    stats = json.loads((d / "drift_stats.json").read_text())["range"]
    lo, hi = (np.array([stats[c][i] for c in FEATURE_COLUMNS]) for i in (0, 1))  # JSON keys are sorted
    X = np.random.default_rng(0).uniform(lo, hi, size=(2000, len(lo)))
    diff = np.abs(pipeline.predict_proba(pd.DataFrame(X, columns=list(FEATURE_COLUMNS)))[:, 1] - model.predict_proba(X)[:, 1]).max()
    if diff > 1e-6:
        sys.exit(f"parity check failed: max |p_old - p_new| = {diff}")
    print(f"OK model.json sha256={manifest['sha256']} scaler.json sha256={manifest['scaler_sha256']} "
          f"max |p_old - p_new| = {diff:.3g} over 2000 rows. You can now delete {legacy}.")


if __name__ == "__main__":
    main()
