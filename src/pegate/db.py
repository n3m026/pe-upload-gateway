"""SQLite scan history as a SHA-256 hash-chained audit log.

One short-lived connection per call (safe across threads). Every row stores
prev_hash (the previous row's row_hash; GENESIS for row 1) and
row_hash = SHA-256(canonical JSON of the row's stored fields incl. id and prev_hash).
Inserts take the write lock with BEGIN IMMEDIATE *before* reading the chain head,
so concurrent writers serialize and can never chain off the same row; the UNIQUE
constraint on prev_hash makes a fork impossible at the storage layer too.
verify_chain() detects modified, deleted, inserted or reordered rows; tail
truncation is only detectable against an externally recorded head (expect_head).
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    ts               TEXT    NOT NULL,
    sha256           TEXT    NOT NULL,
    filename         TEXT,
    size_bytes       INTEGER NOT NULL,
    verdict          TEXT    NOT NULL,
    reason           TEXT,
    malware_probability REAL,
    drift_detected   INTEGER NOT NULL DEFAULT 0,
    drift_flags      TEXT,
    attributions     TEXT,
    model_sha256     TEXT,
    review_threshold REAL    NOT NULL,
    quarantine_threshold REAL NOT NULL,
    stored           INTEGER NOT NULL DEFAULT 0,
    client           TEXT,
    total_ms         REAL,
    signature        TEXT,
    prev_hash        TEXT    NOT NULL UNIQUE,
    row_hash         TEXT    NOT NULL
);
"""
INDEXES = """
CREATE INDEX IF NOT EXISTS scans_ts ON scans (ts);
CREATE INDEX IF NOT EXISTS scans_sha ON scans (sha256);
"""
JSON_COLUMNS = ("drift_flags", "attributions", "signature")
GENESIS = "0" * 64
CHAIN_FIELDS = ("id", "ts", "sha256", "filename", "size_bytes", "verdict", "reason", "malware_probability",
                "drift_detected", "drift_flags", "attributions", "model_sha256", "review_threshold",
                "quarantine_threshold", "stored", "client", "total_ms", "signature", "prev_hash")


def row_hash(stored: dict) -> str:
    """Hash of a row as read back from SQLite (JSON columns as text, booleans as 0/1)."""
    canonical = json.dumps({k: stored.get(k) for k in CHAIN_FIELDS}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _connect(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(_connect(path)) as conn, conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)
        missing = set(CHAIN_FIELDS) - {r["name"] for r in conn.execute("PRAGMA table_info(scans)")}
        if missing:
            raise RuntimeError(f"{path} predates the current hash-chained audit schema (missing {sorted(missing)}) "
                               "and cannot be migrated without breaking the chain; move it aside and restart")
        conn.executescript(INDEXES)


def insert(path: Path, row: dict) -> int:
    row = {k: json.dumps(v) if k in JSON_COLUMNS and v is not None else v
           for k, v in row.items() if k not in ("id", "prev_hash", "row_hash")}
    with closing(_connect(path)) as conn:
        conn.isolation_level = None  # explicit transaction control below
        conn.execute("BEGIN IMMEDIATE")  # write lock first, then read the head: no two writers share a parent
        try:
            head = conn.execute("SELECT id, row_hash FROM scans ORDER BY id DESC LIMIT 1").fetchone()
            row["id"] = head["id"] + 1 if head else 1
            row["prev_hash"] = head["row_hash"] if head else GENESIS
            row["row_hash"] = ""
            # Column names come from the gateway's fixed row keys, never user input; values are bound.
            cols, marks = ", ".join(row), ", ".join("?" for _ in row)
            conn.execute(f"INSERT INTO scans ({cols}) VALUES ({marks})", tuple(row.values()))  # nosec B608
            # Hash what SQLite actually stored (column affinity may turn 1 into 1.0), same as verify_chain.
            stored = dict(conn.execute("SELECT * FROM scans WHERE id = ?", (row["id"],)).fetchone())
            conn.execute("UPDATE scans SET row_hash = ? WHERE id = ?", (row_hash(stored), row["id"]))
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
    return row["id"]


def verify_chain(path: Path, expect_head: str | None = None) -> dict:
    """Walk the chain from GENESIS. `expect_head` is a row_hash recorded earlier (e.g. from
    /api/stats): it must still be in the chain, else rows at or before it were cut or rewritten."""
    errors, prev_id, prev_hash, anchored_at = [], 0, GENESIS, None
    with closing(_connect(path)) as conn:
        for r in conn.execute("SELECT * FROM scans ORDER BY id"):
            d = dict(r)
            if d["id"] != prev_id + 1:
                errors.append(f"id {d['id']}: expected id {prev_id + 1} (row deleted or inserted)")
            if d["prev_hash"] != prev_hash:
                errors.append(f"id {d['id']}: prev_hash does not match row {prev_id} (chain broken)")
            if row_hash(d) != d["row_hash"]:
                errors.append(f"id {d['id']}: row_hash mismatch (row content modified)")
            if d["row_hash"] == expect_head:
                anchored_at = d["id"]
            prev_id, prev_hash = d["id"], d["row_hash"]
    if expect_head and anchored_at is None:
        errors.append(f"expected head {expect_head} not found (log truncated or rewritten)")
    return {"ok": not errors, "rows": prev_id, "head": prev_hash, "anchored_at": anchored_at, "errors": errors}


def _decode(r: sqlite3.Row) -> dict:
    d = dict(r)
    for k in JSON_COLUMNS:
        d[k] = json.loads(d[k]) if d[k] else None
    d["drift_detected"] = bool(d["drift_detected"])
    d["stored"] = bool(d["stored"])
    return d


MAX_PAGE = 100


def page(path: Path, limit: int, before: int | None = None) -> dict:
    """Keyset pagination, newest first. `next_before` feeds the following page (None = end)."""
    limit = max(1, min(limit, MAX_PAGE))
    with closing(_connect(path)) as conn:
        if before is None:
            rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit + 1,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM scans WHERE id < ? ORDER BY id DESC LIMIT ?",
                                (before, limit + 1)).fetchall()
    items = [_decode(r) for r in rows[:limit]]
    return {"items": items, "next_before": items[-1]["id"] if len(rows) > limit else None}


def stats(path: Path, since_iso: str, latency_window: int = 1000) -> dict:
    """Aggregates straight from the scans table; nothing is cached or synthesised."""
    with closing(_connect(path)) as conn:
        q = conn.execute
        by_verdict = dict(q("SELECT verdict, COUNT(*) FROM scans GROUP BY verdict").fetchall())
        recent = dict(q("SELECT verdict, COUNT(*) FROM scans WHERE ts >= ? GROUP BY verdict", (since_iso,)).fetchall())
        reasons = dict(q("SELECT reason, COUNT(*) FROM scans WHERE reason IS NOT NULL GROUP BY reason").fetchall())
        drift = q("SELECT COUNT(*) FROM scans WHERE drift_detected = 1").fetchone()[0]
        first, last = q("SELECT MIN(ts), MAX(ts) FROM scans").fetchone()
        times = sorted(r[0] for r in q("SELECT total_ms FROM scans WHERE total_ms IS NOT NULL "
                                       "ORDER BY id DESC LIMIT ?", (latency_window,)).fetchall())
        head = q("SELECT id, row_hash FROM scans ORDER BY id DESC LIMIT 1").fetchone()

    def pct(p: float) -> float | None:
        return times[min(len(times) - 1, int(p * len(times)))] if times else None

    return {
        "total": sum(by_verdict.values()),
        "by_verdict": by_verdict,
        "by_verdict_since": recent,
        "since": since_iso,
        "parse_error_reasons": reasons,
        "drift_detected": drift,
        "first_ts": first,
        "last_ts": last,
        "latency_ms": {"p50": pct(0.50), "p95": pct(0.95), "window": len(times)},
        # Record this externally to make later tail truncation detectable (scripts/verify_audit_log.py).
        "audit": {"rows": head["id"] if head else 0, "head": head["row_hash"] if head else GENESIS},
    }


def get(path: Path, scan_id: int) -> dict | None:
    with closing(_connect(path)) as conn:
        r = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return _decode(r) if r else None
