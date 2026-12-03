"""Verify the SHA-256 hash chain of the scan audit log.

    python scripts/verify_audit_log.py var/scans.sqlite3 [--expect-head HEX]

Detects modified, deleted, inserted or reordered rows. Tail truncation leaves a
valid (shorter) chain, so it is only detectable with --expect-head: a row_hash you
recorded earlier (GET /api/stats -> audit.head) that must still be in the chain.

Exit codes: 0 chain intact, 1 tampering detected, 2 database missing.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pegate import db


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("db", type=Path)
    ap.add_argument("--expect-head", metavar="HEX", help="previously recorded audit head (row_hash)")
    args = ap.parse_args()
    if not args.db.is_file():
        print(f"no such database: {args.db}", file=sys.stderr)
        sys.exit(2)
    result = db.verify_chain(args.db, args.expect_head)
    for err in result["errors"]:
        print(f"FAIL {err}")
    anchor = f" anchored_at={result['anchored_at']}" if args.expect_head else ""
    print(f"{'OK' if result['ok'] else 'TAMPERED'} rows={result['rows']} head={result['head']}{anchor}")
    sys.exit(0 if result["ok"] else 1)


if __name__ == "__main__":
    main()
