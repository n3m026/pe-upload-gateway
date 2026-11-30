"""SQLite scan history. One short-lived connection per call (safe across threads)."""

from __future__ import annotations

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
    total_ms         REAL
);
CREATE INDEX IF NOT EXISTS scans_ts ON scans (ts);
CREATE INDEX IF NOT EXISTS scans_sha ON scans (sha256);
"""
JSON_COLUMNS = ("drift_flags", "attributions")


def _connect(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(_connect(path)) as conn, conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)


def insert(path: Path, row: dict) -> int:
    row = {k: json.dumps(v) if k in JSON_COLUMNS and v is not None else v for k, v in row.items()}
    # Column names come from the gateway's fixed row keys, never user input; values are bound.
    cols = ", ".join(row)
    marks = ", ".join("?" for _ in row)
    with closing(_connect(path)) as conn, conn:
        return conn.execute(f"INSERT INTO scans ({cols}) VALUES ({marks})", tuple(row.values())).lastrowid  # nosec B608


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
    }


def get(path: Path, scan_id: int) -> dict | None:
    with closing(_connect(path)) as conn:
        r = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return _decode(r) if r else None
