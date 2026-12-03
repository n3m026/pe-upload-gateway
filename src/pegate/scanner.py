"""Bytes in, JSON-serialisable analysis out (probability, SHAP reasons, drift flags).
The verdict itself is pegate.policy's job."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path

from pegate import authenticode, extractor
from pegate.explain import Explainer
from pegate.ml import artifact, drift


class Scanner:
    def __init__(self, models_dir: Path = Path("models"), isolated: bool = True, timeout: float | None = None):
        model, self.manifest = artifact.load(models_dir)
        self.drift_stats = drift.load_stats(models_dir, self.manifest)
        self.explainer = Explainer(model)
        self.isolated = isolated
        self.timeout = timeout or extractor.DEFAULT_TIMEOUT_S
        if isolated:
            extractor.warm_up()

    def scan(self, data: bytes, top_k: int = 5) -> dict:
        """Raises extractor.PEParseError for rejected input (caller decides the policy)."""
        t0 = time.perf_counter()
        features = (extractor.extract_isolated(data, self.timeout) if self.isolated
                    else extractor.extract(data))
        # Signature parsing is attacker-controlled ASN.1, so it runs in the isolated worker too.
        signature = (extractor.extract_isolated(data, self.timeout, target=authenticode.inspect) if self.isolated
                     else authenticode.inspect(data))
        t1 = time.perf_counter()
        result = self.explainer.explain(features, top_k)
        flags = drift.flags(features, self.drift_stats)
        t2 = time.perf_counter()
        return {
            "sha256": hashlib.sha256(data).hexdigest(),
            "size_bytes": len(data),
            "model": {"name": self.manifest["model_name"], "sha256": self.manifest["sha256"]},
            **result,
            "drift_detected": bool(flags),
            "drift_flags": flags,
            "signature": signature,
            "features": features,
            "timing_ms": {"extract": (t1 - t0) * 1000, "model_and_shap": (t2 - t1) * 1000},
        }
