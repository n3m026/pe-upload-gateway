"""Training-distribution drift flags for serving.

Statistics come from the *training split only* (same grouped split as the model),
are written to models/drift_stats.json, and pinned by SHA-256 in manifest.json.
A file is flagged when a feature lies outside the training range, or when a
discrete header field takes a value seen in fewer than RARE_BELOW training rows
(e.g. MinorLinkerVersion=38 from VS2022: 5 rows).
"""

from __future__ import annotations

import hmac
import json
from pathlib import Path

import pandas as pd

from pegate.features import FEATURE_COLUMNS
from pegate.ml import artifact

STATS_FILE = "drift_stats.json"
RARE_BELOW = 50
# Enum/version-like fields where an exact value either was or was not seen in training.
DISCRETE = (
    "Machine", "SizeOfOptionalHeader", "Characteristics", "MajorLinkerVersion", "MinorLinkerVersion",
    "SectionAlignment", "FileAlignment", "MajorOperatingSystemVersion", "MinorOperatingSystemVersion",
    "MajorImageVersion", "MinorImageVersion", "MajorSubsystemVersion", "MinorSubsystemVersion",
    "Subsystem", "DllCharacteristics", "LoaderFlags", "NumberOfRvaAndSizes",
)


def _key(v: float) -> str:
    return repr(float(v))


def compute_stats(train: pd.DataFrame) -> dict:
    return {
        "rows": len(train),
        "rare_below": RARE_BELOW,
        "range": {c: [float(train[c].min()), float(train[c].max())] for c in FEATURE_COLUMNS},
        "discrete_counts": {c: {_key(v): int(n) for v, n in train[c].value_counts().items()} for c in DISCRETE},
    }


def write_stats(stats: dict, model_dir: Path) -> str:
    """Write drift_stats.json and pin its SHA-256 into the existing manifest."""
    path = model_dir / STATS_FILE
    path.write_text(json.dumps(stats, indent=1, sort_keys=True))
    digest = artifact.sha256_file(path)
    manifest_path = model_dir / artifact.MANIFEST_FILE
    manifest = json.loads(manifest_path.read_text())
    manifest["drift_stats_sha256"] = digest
    manifest_path.write_text(json.dumps(manifest, indent=2))
    return digest


def load_stats(model_dir: Path, manifest: dict) -> dict:
    path = model_dir / STATS_FILE
    expected = manifest.get("drift_stats_sha256")
    if not expected:
        raise artifact.ArtifactIntegrityError("manifest has no drift_stats_sha256; run `python -m pegate.ml.calibrate`")
    actual = artifact.sha256_file(path)
    if not hmac.compare_digest(actual, expected):
        raise artifact.ArtifactIntegrityError(f"{path}: sha256 {actual} != pinned {expected}")
    return json.loads(path.read_text())


def flags(features: dict[str, float], stats: dict) -> list[dict]:
    out = []
    rare_below = stats["rare_below"]
    for c in FEATURE_COLUMNS:
        v = features[c]
        lo, hi = stats["range"][c]
        if v < lo or v > hi:
            out.append({"feature": c, "value": v, "flag": "out_of_range", "train_min": lo, "train_max": hi})
        elif c in stats["discrete_counts"]:
            n = stats["discrete_counts"][c].get(_key(v), 0)
            if n < rare_below:
                out.append({"feature": c, "value": v, "flag": "rare_value", "train_rows_with_value": n})
    return out
