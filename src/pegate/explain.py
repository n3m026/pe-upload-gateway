"""Per-scan SHAP explanations (exact TreeSHAP over the XGBoost step).

Attributions are in log-odds of P(malware). StandardScaler is a per-feature affine
map, so each scaled column still corresponds to exactly one raw feature; we report
the raw value next to its attribution. Additivity holds:
    base_value + sum(all shap values) == logit(malware_probability)
"""

from __future__ import annotations

import numpy as np
import pandas as pd
import shap

from pegate.features import FEATURE_COLUMNS


class Explainer:
    def __init__(self, pipeline):
        self.pipeline = pipeline
        self._scaler = pipeline.named_steps["scaler"]
        self._tree = shap.TreeExplainer(pipeline.named_steps["clf"])

    def explain(self, features: dict[str, float], top_k: int = 5) -> dict:
        X = pd.DataFrame([features], columns=list(FEATURE_COLUMNS))
        shap_row = np.ravel(self._tree.shap_values(self._scaler.transform(X)))
        # Read after shap_values(): with shap 0.54 + xgboost 3.x, expected_value is wrong
        # until the first call (caught by test_additivity_matches_probability).
        base_value = float(np.ravel(self._tree.expected_value)[0])
        proba = float(self.pipeline.predict_proba(X)[0, 1])
        order = np.argsort(-np.abs(shap_row))[:top_k]
        return {
            "malware_probability": proba,
            "units": "log-odds",
            "base_value": base_value,
            "attributions": [
                {
                    "feature": FEATURE_COLUMNS[i],
                    "value": float(X.iat[0, i]),
                    "shap": float(shap_row[i]),
                    "direction": "malware" if shap_row[i] > 0 else "benign",
                }
                for i in order
            ],
            "shap_sum": float(shap_row.sum()),  # base_value + shap_sum = logit(p); lets clients verify
        }
