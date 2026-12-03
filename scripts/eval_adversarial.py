"""Benchmark evasion resistance under functionality-preserving PE edits.

    python scripts/eval_adversarial.py [--data PATH] [--models-dir models] [--reports-dir reports]

See pegate/ml/adversarial.py for the edit definitions. Writes reports/adversarial_eval.{md,json}.
"""

from pegate.ml.adversarial import main

if __name__ == "__main__":
    main()
