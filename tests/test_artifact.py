import ast
import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

import pegate
from pegate.features import FEATURE_COLUMNS
from pegate.ml import artifact


@pytest.fixture
def saved(tmp_path):
    rng = np.random.default_rng(0)
    X = pd.DataFrame(rng.normal(size=(200, len(FEATURE_COLUMNS))) * 50 + 7, columns=list(FEATURE_COLUMNS))
    y = (X.iloc[:, 0] > 7).astype(int)
    pipe = Pipeline([("scaler", StandardScaler()),
                     ("clf", XGBClassifier(n_estimators=15, max_depth=3, random_state=0))]).fit(X, y)
    manifest = artifact.save(pipe, tmp_path, {"model_name": "t"})
    return tmp_path, manifest, X, pipe


def test_roundtrip_is_pickle_free_and_bit_identical(saved):
    d, manifest, X, pipe = saved
    model, loaded = artifact.load(d)
    assert loaded["sha256"] == manifest["sha256"] and len(manifest["scaler_sha256"]) == 64
    assert {p.name for p in d.iterdir()} == {"model.json", "scaler.json", "manifest.json"}
    assert np.array_equal(model.predict_proba(X), pipe.predict_proba(X))  # same maths, same floats


def test_non_xgboost_pipeline_refused(tmp_path):
    from sklearn.linear_model import LogisticRegression
    X, y = np.eye(4), [0, 1, 0, 1]
    pipe = Pipeline([("scaler", StandardScaler()), ("clf", LogisticRegression())]).fit(X, y)
    with pytest.raises(ValueError, match="pickle-free"):
        artifact.save(pipe, tmp_path, {})


def test_tampered_scaler_refused(saved):
    d, _, _, _ = saved
    params = json.loads((d / artifact.SCALER_FILE).read_text())
    params["scale"][0] *= 1000  # silently shrink one feature's influence
    (d / artifact.SCALER_FILE).write_text(json.dumps(params))
    with pytest.raises(artifact.ArtifactIntegrityError, match="scaler.json"):
        artifact.load(d)


def test_legacy_pickle_is_never_loaded(saved):
    d, _, _, _ = saved
    (d / artifact.MODEL_FILE).rename(d / artifact.LEGACY_PICKLE)
    with pytest.raises(artifact.ArtifactIntegrityError, match="migrate_joblib_model"):
        artifact.load(d)


RUNTIME_MODULES = ("gateway", "scanner", "explain", "extractor", "policy", "db", "ratelimit", "features",
                   "ml/artifact", "ml/drift")
BANNED = {"pickle", "joblib", "shap", "cloudpickle", "dill", "_pickle"}


@pytest.mark.parametrize("module", RUNTIME_MODULES)
def test_runtime_server_path_never_imports_pickle_libraries(module):
    """AST check of every module the server imports: no pickle-family or shap import at all."""
    src = Path(pegate.__file__).parent / f"{module}.py"
    for node in ast.walk(ast.parse(src.read_text())):
        names = ([a.name for a in node.names] if isinstance(node, ast.Import)
                 else [node.module or ""] if isinstance(node, ast.ImportFrom) else [])
        assert not {n.split(".")[0] for n in names} & BANNED, f"{module}.py imports {names}"


def test_tampered_model_refused_before_parse(saved):
    d, _, _, _ = saved
    with open(d / artifact.MODEL_FILE, "ab") as f:
        f.write(b"\x00")
    with pytest.raises(artifact.ArtifactIntegrityError):
        artifact.load(d)


def test_pinned_hash_overrides_manifest(saved, monkeypatch):
    d, _, _, _ = saved
    monkeypatch.setenv("EXPECTED_MODEL_SHA256", "0" * 64)
    with pytest.raises(artifact.ArtifactIntegrityError):
        artifact.load(d)


def test_missing_artifacts_fail_closed_with_guidance(tmp_path):
    with pytest.raises(artifact.ArtifactIntegrityError, match="pegate.ml.train"):
        artifact.load(tmp_path)


def test_gateway_refuses_to_start_without_model(tmp_path):
    from fastapi.testclient import TestClient

    from pegate.gateway import Settings, create_app
    app = create_app(Settings(api_keys=("k" * 32,), models_dir=tmp_path / "none",
                              db_path=tmp_path / "s.db", quarantine_dir=tmp_path / "q"))
    with pytest.raises(artifact.ArtifactIntegrityError, match="model artifacts missing"):
        with TestClient(app):
            pass
