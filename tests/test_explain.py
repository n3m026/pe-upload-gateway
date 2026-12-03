"""Explanation contract on a small XGBoost pipeline trained in-test, served pickle-free."""

import json
import math

import numpy as np
import pandas as pd
import pytest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from pe_builder import build_pe
from pegate.explain import Explainer
from pegate.extractor import extract
from pegate.features import FEATURE_COLUMNS
from pegate.ml import artifact


@pytest.fixture(scope="module")
def explainer(tmp_path_factory):
    rng = np.random.default_rng(0)
    X = pd.DataFrame(rng.normal(size=(400, len(FEATURE_COLUMNS))), columns=list(FEATURE_COLUMNS))
    y = (X["SectionsMaxEntropy"] + 0.3 * X["ImportsNb"] > 0).astype(int)
    pipe = Pipeline([("scaler", StandardScaler()),
                     ("clf", XGBClassifier(n_estimators=30, max_depth=3, random_state=0))]).fit(X, y)
    d = tmp_path_factory.mktemp("m")
    artifact.save(pipe, d, {"model_name": "t"})
    return Explainer(artifact.load(d)[0])


def test_contract_is_json_serialisable_top_k(explainer):
    out = explainer.explain(extract(build_pe()), top_k=4)
    json.dumps(out)  # must not raise
    assert len(out["attributions"]) == 4
    a = out["attributions"]
    assert {"feature", "value", "shap", "direction"} <= set(a[0])
    assert all(x["feature"] in FEATURE_COLUMNS for x in a)
    assert [abs(x["shap"]) for x in a] == sorted((abs(x["shap"]) for x in a), reverse=True)
    assert all(x["direction"] == ("malware" if x["shap"] > 0 else "benign") for x in a)


def test_additivity_matches_probability(explainer):
    out = explainer.explain(extract(build_pe()))
    logit = math.log(out["malware_probability"] / (1 - out["malware_probability"]))
    assert out["base_value"] + out["shap_sum"] == pytest.approx(logit, abs=1e-4)


def test_signal_feature_ranks_first(explainer):
    out = explainer.explain(extract(build_pe()), top_k=1)
    assert out["attributions"][0]["feature"] in ("SectionsMaxEntropy", "ImportsNb")
