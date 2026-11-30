import numpy as np
import pytest
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from pegate.ml import artifact


@pytest.fixture
def saved(tmp_path):
    rng = np.random.default_rng(0)
    X = rng.normal(size=(40, 3))
    y = (X[:, 0] > 0).astype(int)
    model = Pipeline([("s", StandardScaler()), ("c", LogisticRegression())]).fit(X, y)
    manifest = artifact.save(model, tmp_path, {"model_name": "t"})
    return tmp_path, manifest, X


def test_roundtrip_verifies_and_predicts(saved):
    d, manifest, X = saved
    model, loaded = artifact.load(d)
    assert loaded["sha256"] == manifest["sha256"] and len(manifest["sha256"]) == 64
    assert model.predict(X).shape == (40,)


def test_tampered_model_refused_before_unpickle(saved):
    d, _, _ = saved
    with open(d / artifact.MODEL_FILE, "ab") as f:
        f.write(b"\x00")
    with pytest.raises(artifact.ArtifactIntegrityError):
        artifact.load(d)


def test_pinned_hash_overrides_manifest(saved, monkeypatch):
    d, _, _ = saved
    monkeypatch.setenv("EXPECTED_MODEL_SHA256", "0" * 64)
    with pytest.raises(artifact.ArtifactIntegrityError):
        artifact.load(d)
