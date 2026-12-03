"""Hash-chained audit log: tamper, delete, insert, truncate, legacy DB and concurrent writers."""

import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from pegate import db

SCRIPT = Path(__file__).parent.parent / "scripts" / "verify_audit_log.py"


def row(i: int) -> dict:
    return {"ts": f"2026-12-02T00:00:{i % 60:02d}.000+00:00", "sha256": f"{i:064x}", "filename": f"f{i}.exe",
            "size_bytes": 100 + i, "verdict": "ALLOW", "reason": None, "malware_probability": 0.01 * (i % 100),
            "drift_detected": bool(i % 2), "drift_flags": [{"feature": "MinorLinkerVersion", "value": 38.0}],
            "attributions": [], "model_sha256": "m" * 64, "review_threshold": 0.2, "quarantine_threshold": 1,
            "stored": i % 3 == 0, "client": "127.0.0.1", "total_ms": 12.5}


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "scans.sqlite3"
    db.init(path)
    for i in range(1, 6):
        assert db.insert(path, row(i)) == i
    return path


def sql(path, statement, *args):
    with sqlite3.connect(path) as conn:
        conn.execute(statement, args)


def test_intact_chain_verifies_and_head_is_exposed(log):
    result = db.verify_chain(log)
    assert result["ok"] and result["rows"] == 5 and result["errors"] == []
    assert db.stats(log, "2000")["audit"] == {"rows": 5, "head": result["head"]}
    # int written to a REAL column (quarantine_threshold=1) still verifies: hash covers stored values


def test_modified_row_detected(log):
    sql(log, "UPDATE scans SET verdict = 'QUARANTINE' WHERE id = 3")
    result = db.verify_chain(log)
    assert not result["ok"] and any("id 3: row_hash mismatch" in e for e in result["errors"])


def test_deleted_row_detected(log):
    sql(log, "DELETE FROM scans WHERE id = 2")
    errors = db.verify_chain(log)["errors"]
    assert any("expected id 2" in e for e in errors) and any("id 3: prev_hash" in e for e in errors)


def test_inserted_forged_row_detected(log):
    """Replace row 3 with a self-consistent forgery: its own hash is right, but row 4 no longer links."""
    sql(log, "DELETE FROM scans WHERE id = 3")
    with sqlite3.connect(log) as conn:
        conn.row_factory = sqlite3.Row
        prev = conn.execute("SELECT row_hash FROM scans WHERE id = 2").fetchone()[0]
        forged = {**row(99), "id": 3, "prev_hash": prev, "drift_flags": "[]", "attributions": "[]",
                  "drift_detected": 0, "stored": 0, "quarantine_threshold": 1.0}  # stored form (REAL)
        forged["row_hash"] = db.row_hash(forged)
        cols = ", ".join(forged)
        conn.execute(f"INSERT INTO scans ({cols}) VALUES ({', '.join('?' * len(forged))})", tuple(forged.values()))
    errors = db.verify_chain(log)["errors"]
    assert errors == ["id 4: prev_hash does not match row 3 (chain broken)"]


def test_tail_truncation_needs_and_uses_expected_head(log):
    head = db.verify_chain(log)["head"]
    sql(log, "DELETE FROM scans WHERE id >= 4")
    assert db.verify_chain(log)["ok"]  # a shorter chain is internally consistent ...
    result = db.verify_chain(log, expect_head=head)
    assert not result["ok"] and "not found" in result["errors"][0]  # ... but the recorded head is gone


def test_expected_head_allows_growth_after_anchoring(log):
    head = db.verify_chain(log)["head"]
    db.insert(log, row(6))
    result = db.verify_chain(log, expect_head=head)
    assert result["ok"] and result["anchored_at"] == 5 and result["rows"] == 6


def test_fork_impossible_at_storage_layer(log):
    with pytest.raises(sqlite3.IntegrityError):
        prev = db.verify_chain(log)["head"]
        sql(log, "INSERT INTO scans (ts, sha256, size_bytes, verdict, review_threshold, quarantine_threshold, "
                 "prev_hash, row_hash) VALUES ('t', 's', 1, 'ALLOW', 0.2, 0.9, ?, 'x')", prev)
        sql(log, "INSERT INTO scans (ts, sha256, size_bytes, verdict, review_threshold, quarantine_threshold, "
                 "prev_hash, row_hash) VALUES ('t', 's', 1, 'ALLOW', 0.2, 0.9, ?, 'y')", prev)  # same parent


def test_legacy_unchained_database_refused(tmp_path):
    path = tmp_path / "old.sqlite3"
    sql(path, "CREATE TABLE scans (id INTEGER PRIMARY KEY, ts TEXT)")
    with pytest.raises(RuntimeError, match="hash-chained"):
        db.init(path)


def test_concurrent_writers_never_fork_the_chain(tmp_path):
    """8 threads x 40 inserts on one file: 320 contiguous ids, one linear chain, zero forks."""
    path = tmp_path / "scans.sqlite3"
    db.init(path)
    failures = []

    def writer(t):
        try:
            for i in range(40):
                db.insert(path, row(t * 1000 + i))
        except Exception as e:  # surface any lock/integrity error from a worker thread
            failures.append(repr(e))

    threads = [threading.Thread(target=writer, args=(t,)) for t in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert failures == []
    result = db.verify_chain(path)
    assert result["ok"] and result["rows"] == 320
    with sqlite3.connect(path) as conn:
        ids = [r[0] for r in conn.execute("SELECT id FROM scans ORDER BY id")]
        parents = conn.execute("SELECT COUNT(DISTINCT prev_hash) FROM scans").fetchone()[0]
    assert ids == list(range(1, 321)) and parents == 320


def test_cli_exit_codes(log, tmp_path):
    def run(*args):
        return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)], capture_output=True, text=True)

    head = db.verify_chain(log)["head"]
    ok = run(log, "--expect-head", head)
    assert ok.returncode == 0 and ok.stdout.startswith("OK rows=5") and "anchored_at=5" in ok.stdout
    sql(log, "UPDATE scans SET filename = 'x' WHERE id = 1")
    bad = run(log)
    assert bad.returncode == 1 and "FAIL id 1: row_hash mismatch" in bad.stdout
    assert run(tmp_path / "missing.sqlite3").returncode == 2
