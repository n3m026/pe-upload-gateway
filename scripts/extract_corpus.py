"""Build a training CSV in the dataset's schema from folders of labeled PE files.

    python scripts/extract_corpus.py --benign C:/corpus/benign --malware D:/corpus/malware \
        --out data/raw/modern.csv [--base data/raw/Malware_Classification.csv]

This is how a modern-toolchain corpus (e.g. current Windows/VS2022 builds) enters
training: features come from the same hardened extractor the gateway uses (isolated
worker, timeouts, caps), so train and serve cannot skew. Unparseable files are
counted and skipped. With --base, rows are appended to an existing dataset CSV.
Then: python -m pegate.ml.train --data OUT && python -m pegate.ml.calibrate --data OUT

Note: EMBER2018/2024 ship *precomputed EMBER feature vectors*, not these 54 features,
and not the binaries; they cannot be fed in directly. You need the raw PE files.
"""

from __future__ import annotations

import argparse
import hashlib
from collections import Counter
from pathlib import Path

import pandas as pd

from pegate import extractor
from pegate.features import FEATURE_COLUMNS


def extract_dir(root: Path, legitimate: int, skipped: Counter) -> list[dict]:
    rows = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        data = path.read_bytes()
        try:
            features = extractor.extract_isolated(data)
        except extractor.PEParseError as e:
            skipped[e.reason] += 1
            continue
        rows.append({"md5": hashlib.md5(data, usedforsecurity=False).hexdigest(), **features,
                     "legitimate": legitimate})
    return rows


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--benign", type=Path, action="append", default=[], help="folder of benign PEs (repeatable)")
    ap.add_argument("--malware", type=Path, action="append", default=[], help="folder of malware PEs (repeatable)")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--base", type=Path, help="existing dataset CSV to append to")
    args = ap.parse_args()
    if not args.benign and not args.malware:
        ap.error("give at least one --benign or --malware folder")

    skipped: Counter = Counter()
    rows = [r for d in args.benign for r in extract_dir(d, 1, skipped)]
    rows += [r for d in args.malware for r in extract_dir(d, 0, skipped)]
    new = pd.DataFrame(rows, columns=["md5", *FEATURE_COLUMNS, "legitimate"])
    out = pd.concat([pd.read_csv(args.base, dtype=str), new.astype(str)], ignore_index=True) if args.base else new
    args.out.parent.mkdir(parents=True, exist_ok=True)
    out.to_csv(args.out, index=False)
    extractor.shutdown_pool()
    print(f"wrote {len(out):,} rows to {args.out} ({len(new):,} extracted; skipped {dict(skipped) or 'none'})")


if __name__ == "__main__":
    main()
