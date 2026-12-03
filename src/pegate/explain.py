"""Per-scan explanations: exact TreeSHAP computed by XGBoost's own C++ core
(`Booster.predict(pred_contribs=True)`), no shap package and no pickle.

Attributions are in log-odds of P(malware). StandardScaler is a per-feature affine
map, so each scaled column still corresponds to exactly one raw feature; we report
the raw value next to its attribution. Additivity:
    base_value + shap_sum == logit(malware_probability)   (up to float32 rounding)
"""

from __future__ import annotations

import numpy as np

from pegate.features import FEATURE_COLUMNS


class Explainer:
    def __init__(self, model):
        self.model = model  # pegate.ml.artifact.Model

    def explain(self, features: dict[str, float], top_k: int = 5) -> dict:
        x = np.array([[features[c] for c in FEATURE_COLUMNS]], dtype=np.float64)
        contribs = self.model.contributions(x)[0]
        shap_row, base_value = contribs[:-1], float(contribs[-1])
        proba = float(self.model.predict_proba(x)[0, 1])
        order = np.argsort(-np.abs(shap_row))[:top_k]
        return {
            "malware_probability": proba,
            "units": "log-odds",
            "base_value": base_value,
            "attributions": [
                {
                    "feature": FEATURE_COLUMNS[i],
                    "value": float(x[0, i]),
                    "shap": float(shap_row[i]),
                    "direction": "malware" if shap_row[i] > 0 else "benign",
                }
                for i in order
            ],
            "shap_sum": float(shap_row.sum()),  # base_value + shap_sum = logit(p); lets clients verify
        }
