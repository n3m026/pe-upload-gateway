"""Fetch the PE malware dataset into data/raw/ and verify its SHA-256.

Usage:
    python scripts/fetch_dataset.py --local PATH/TO/Malware_Classification.csv
    python scripts/fetch_dataset.py --kaggle OWNER/DATASET-SLUG   # needs `pip install kaggle` + ~/.kaggle/kaggle.json

Either way the file must hash to EXPECTED_SHA256, or it is deleted and the
script exits non-zero. This pins every benchmark number to one exact file.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
# subprocess runs only the kaggle CLI with a fixed argv list and no shell.
import subprocess  # nosec B404
import sys
import tempfile
import zipfile
from pathlib import Path

FILENAME = "Malware_Classification.csv"
EXPECTED_SHA256 = "b197653c650be2572c2b911f78ace7f70afbc59952084029405cdc72bd312bdf"
DEST = Path(__file__).resolve().parent.parent / "data" / "raw" / FILENAME


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def from_kaggle(slug: str, tmp: Path) -> Path:
    kaggle = shutil.which("kaggle")
    if kaggle is None:
        sys.exit("kaggle CLI not found: pip install kaggle and place your API token in ~/.kaggle/kaggle.json")
    subprocess.run([kaggle, "datasets", "download", "-d", slug, "-p", str(tmp)], check=True)  # nosec B603
    for archive in tmp.glob("*.zip"):
        with zipfile.ZipFile(archive) as zf:
            # Read the one member by basename: never extract arbitrary paths (zip-slip).
            member = next((n for n in zf.namelist() if Path(n).name == FILENAME), None)
            if member:
                out = tmp / FILENAME
                with zf.open(member) as src, open(out, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                return out
    sys.exit(f"{FILENAME} not found in Kaggle dataset {slug}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--local", type=Path, help="existing copy of the CSV (e.g. the v1 repo's data/ folder)")
    src.add_argument("--kaggle", metavar="OWNER/SLUG", help="Kaggle dataset slug")
    args = ap.parse_args()

    DEST.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        source = args.local if args.local else from_kaggle(args.kaggle, Path(tmp))
        if not source.is_file():
            sys.exit(f"not a file: {source}")
        shutil.copyfile(source, DEST)

    actual = sha256(DEST)
    if actual != EXPECTED_SHA256:
        DEST.unlink()
        sys.exit(f"SHA-256 mismatch: got {actual}, expected {EXPECTED_SHA256}. File removed.")
    print(f"OK {DEST} sha256={actual}")


if __name__ == "__main__":
    main()
