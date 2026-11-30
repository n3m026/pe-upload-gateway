"""Model artifact export/load with SHA-256 integrity verification.

joblib uses pickle, and loading a pickle can run arbitrary code. We therefore
hash the file and compare it against the manifest *before* calling
joblib.load. Limitation: this only detects tampering if the manifest itself is
trusted (shipped read-only in the image, or pinned via EXPECTED_MODEL_SHA256).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path

import joblib

MODEL_FILE = "model.joblib"
MANIFEST_FILE = "manifest.json"


class ArtifactIntegrityError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def save(model, out_dir: Path, metadata: dict) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    model_path = out_dir / MODEL_FILE
    joblib.dump(model, model_path)
    manifest = {**metadata, "model_file": MODEL_FILE, "sha256": sha256_file(model_path)}
    (out_dir / MANIFEST_FILE).write_text(json.dumps(manifest, indent=2))
    return manifest


def load(model_dir: Path, expected_sha256: str | None = None):
    """Verify then load. `expected_sha256` (or env EXPECTED_MODEL_SHA256) overrides the manifest."""
    missing = [f for f in (MANIFEST_FILE, MODEL_FILE) if not (model_dir / f).is_file()]
    if missing:
        raise ArtifactIntegrityError(
            f"model artifacts missing in {model_dir.resolve()}: {', '.join(missing)}. Build them with "
            "`python -m pegate.ml.train` then `python -m pegate.ml.calibrate`, and mount the folder "
            "read-only at /app/models (see README). Refusing to start without a verified model.")
    manifest = json.loads((model_dir / MANIFEST_FILE).read_text())
    expected = expected_sha256 or os.environ.get("EXPECTED_MODEL_SHA256") or manifest["sha256"]
    model_path = model_dir / MODEL_FILE  # fixed name: never trust a path from the manifest
    actual = sha256_file(model_path)
    if not hmac.compare_digest(actual, expected):
        raise ArtifactIntegrityError(f"{model_path}: sha256 {actual} != expected {expected}")
    return joblib.load(model_path), manifest  # unpickled only after the hash check above
