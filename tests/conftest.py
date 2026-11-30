"""Shared fixtures. A tiny model is trained in-test so CI needs neither dataset nor models/."""

import pytest

import tiny_model


@pytest.fixture(scope="session")
def tiny_models_dir(tmp_path_factory):
    """Real artifact layout (model.joblib + manifest + pinned drift_stats.json)."""
    return tiny_model.build(tmp_path_factory.mktemp("models"))
