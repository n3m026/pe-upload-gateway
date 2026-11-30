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
    cols = ", ".join(row)  # keys are fixed by the gateway code, never user input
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


def recent(path: Path, limit: int) -> list[dict]:
    with closing(_connect(path)) as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [_decode(r) for r in rows]


def get(path: Path, scan_id: int) -> dict | None:
    with closing(_connect(path)) as conn:
        r = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return _decode(r) if r else None
