"""Build a TINY test-only model artifact (model.joblib + manifest + pinned drift stats).

    python tests/tiny_model.py OUT_DIR

Used by the pytest fixtures and by the CI container smoke test, where the real
model (trained from the gitignored dataset) is unavailable. Its predictions are
meaningless; it only gives the gateway a verified artifact with the real layout.
Never deploy it: manifest.model_name says "tiny-test-xgb".
"""

import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

sys.path.insert(0, str(Path(__file__).parent))
from pe_builder import build_pe  # noqa: E402
from pegate.extractor import extract  # noqa: E402
from pegate.features import FEATURE_COLUMNS  # noqa: E402
from pegate.ml import artifact, drift  # noqa: E402


def build(out_dir: Path) -> Path:
    """Training rows are jittered copies of the synthetic PE's own features, so that file
    is in-distribution for the drift checks and real scans exercise every code path."""
    rng = np.random.default_rng(0)
    base = np.array([extract(build_pe())[c] for c in FEATURE_COLUMNS])
    X = pd.DataFrame(np.tile(base, (400, 1)) * rng.uniform(0.8, 1.2, (400, len(base))),
                     columns=list(FEATURE_COLUMNS))
    X.loc[:, list(drift.DISCRETE)] = base[[FEATURE_COLUMNS.index(c) for c in drift.DISCRETE]]
    X = pd.concat([X, pd.DataFrame([base], columns=list(FEATURE_COLUMNS))], ignore_index=True)
    y = (X["SizeOfCode"] > base[FEATURE_COLUMNS.index("SizeOfCode")]).astype(int)
    pipe = Pipeline([("scaler", StandardScaler()),
                     ("clf", XGBClassifier(n_estimators=20, max_depth=3, random_state=0))]).fit(X, y)
    artifact.save(pipe, out_dir, {"model_name": "tiny-test-xgb", "feature_columns": list(FEATURE_COLUMNS)})
    drift.write_stats(drift.compute_stats(X), out_dir)
    return out_dir


if __name__ == "__main__":
    print(build(Path(sys.argv[1])))
