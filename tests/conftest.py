"""Shared fixtures. A tiny model is trained in-test so CI needs neither dataset nor models/."""

import numpy as np
import pandas as pd
import pytest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from pe_builder import build_pe
from pegate.extractor import extract
from pegate.features import FEATURE_COLUMNS
from pegate.ml import artifact, drift


@pytest.fixture(scope="session")
def tiny_models_dir(tmp_path_factory):
    """Real artifact layout (model.joblib + manifest + pinned drift_stats.json).

    Training rows are jittered copies of the synthetic PE's own features, so that
    file is in-distribution for the drift checks and real scans exercise every path.
    """
    d = tmp_path_factory.mktemp("models")
    rng = np.random.default_rng(0)
    base = np.array([extract(build_pe())[c] for c in FEATURE_COLUMNS])
    X = pd.DataFrame(np.tile(base, (400, 1)) * rng.uniform(0.8, 1.2, (400, len(base))),
                     columns=list(FEATURE_COLUMNS))
    X.loc[:, list(drift.DISCRETE)] = base[[FEATURE_COLUMNS.index(c) for c in drift.DISCRETE]]
    X = pd.concat([X, pd.DataFrame([base], columns=list(FEATURE_COLUMNS))], ignore_index=True)
    y = (X["SizeOfCode"] > base[FEATURE_COLUMNS.index("SizeOfCode")]).astype(int)
    pipe = Pipeline([("scaler", StandardScaler()),
                     ("clf", XGBClassifier(n_estimators=20, max_depth=3, random_state=0))]).fit(X, y)
    artifact.save(pipe, d, {"model_name": "tiny-test-xgb", "feature_columns": list(FEATURE_COLUMNS)})
    drift.write_stats(drift.compute_stats(X), d)
    return d
