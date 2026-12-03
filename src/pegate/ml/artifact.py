"""Model artifact export/load with zero pickle and SHA-256 integrity verification.

    model.json    XGBoost's native JSON booster format (Booster.save_model): plain data
    scaler.json   StandardScaler mean_/scale_ as JSON numbers (float repr round-trips exactly)
    manifest.json pins the SHA-256 of both

Both files are hashed and compared with hmac.compare_digest *before* they are
parsed, and parsing them is pure data loading: no code can run at load time.
Limitation: tampering is only detected if the manifest itself is trusted (shipped
read-only, or the model hash pinned via EXPECTED_MODEL_SHA256).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path

import numpy as np
import xgboost as xgb

from pegate.features import FEATURE_COLUMNS

MODEL_FILE = "model.json"
SCALER_FILE = "scaler.json"
MANIFEST_FILE = "manifest.json"
LEGACY_PICKLE = "model.joblib"


class ArtifactIntegrityError(RuntimeError):
    pass


class Model:
    """StandardScaler + XGBoost booster rebuilt from JSON. Same maths as the trained Pipeline."""

    def __init__(self, booster: xgb.Booster, mean: np.ndarray, scale: np.ndarray):
        self.booster, self.mean, self.scale = booster, mean, scale

    def _dmatrix(self, X) -> xgb.DMatrix:
        return xgb.DMatrix((np.asarray(X, dtype=np.float64) - self.mean) / self.scale)

    def predict_proba(self, X) -> np.ndarray:
        p = self.booster.predict(self._dmatrix(X))
        return np.column_stack([1.0 - p, p])

    def contributions(self, X) -> np.ndarray:
        """Exact TreeSHAP in log-odds from XGBoost's C++ core; last column is the bias (base value)."""
        return self.booster.predict(self._dmatrix(X), pred_contribs=True)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def save(pipeline, out_dir: Path, metadata: dict) -> dict:
    """Export a fitted Pipeline(scaler=StandardScaler, clf=XGBClassifier) without pickle."""
    scaler, clf = pipeline.named_steps["scaler"], pipeline.named_steps["clf"]
    if not hasattr(clf, "get_booster"):
        raise ValueError(f"only XGBoost pipelines can be exported pickle-free, got {type(clf).__name__}")
    out_dir.mkdir(parents=True, exist_ok=True)
    clf.get_booster().save_model(str(out_dir / MODEL_FILE))
    (out_dir / SCALER_FILE).write_text(json.dumps({"mean": scaler.mean_.tolist(), "scale": scaler.scale_.tolist()}))
    manifest = {**metadata, "model_file": MODEL_FILE, "sha256": sha256_file(out_dir / MODEL_FILE),
                "scaler_sha256": sha256_file(out_dir / SCALER_FILE)}
    (out_dir / MANIFEST_FILE).write_text(json.dumps(manifest, indent=2))
    return manifest


def _verify(path: Path, expected: str | None, what: str) -> None:
    if not expected:
        raise ArtifactIntegrityError(f"manifest pins no sha256 for {what}; re-export the model")
    actual = sha256_file(path)
    if not hmac.compare_digest(actual, expected):
        raise ArtifactIntegrityError(f"{path}: sha256 {actual} != expected {expected}")


def load(model_dir: Path, expected_sha256: str | None = None) -> tuple[Model, dict]:
    """Verify then load. `expected_sha256` (or env EXPECTED_MODEL_SHA256) overrides the manifest's model hash."""
    missing = [f for f in (MANIFEST_FILE, MODEL_FILE, SCALER_FILE) if not (model_dir / f).is_file()]
    if missing:
        hint = (" Found legacy model.joblib: convert it with `python scripts/migrate_joblib_model.py`."
                if (model_dir / LEGACY_PICKLE).is_file() else "")
        raise ArtifactIntegrityError(
            f"model artifacts missing in {model_dir.resolve()}: {', '.join(missing)}. Build them with "
            "`python -m pegate.ml.train` then `python -m pegate.ml.calibrate`, and mount the folder "
            f"read-only at /app/models (see README). Refusing to start without a verified model.{hint}")
    manifest = json.loads((model_dir / MANIFEST_FILE).read_text())
    # Fixed file names: never trust a path from the manifest.
    _verify(model_dir / MODEL_FILE,
            expected_sha256 or os.environ.get("EXPECTED_MODEL_SHA256") or manifest.get("sha256"), MODEL_FILE)
    _verify(model_dir / SCALER_FILE, manifest.get("scaler_sha256"), SCALER_FILE)

    booster = xgb.Booster()
    booster.load_model(str(model_dir / MODEL_FILE))  # JSON parse only, after the hash check
    params = json.loads((model_dir / SCALER_FILE).read_text())
    mean = np.asarray(params["mean"], dtype=np.float64)
    scale = np.asarray(params["scale"], dtype=np.float64)
    n = len(FEATURE_COLUMNS)
    if mean.shape != (n,) or scale.shape != (n,) or not (np.isfinite(mean).all() and (scale > 0).all()):
        raise ArtifactIntegrityError(f"{SCALER_FILE}: expected {n} finite means and positive scales")
    return Model(booster, mean, scale), manifest
