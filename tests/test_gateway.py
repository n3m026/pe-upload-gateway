"""Every gateway control, end to end through the ASGI app."""

import asyncio
import hashlib
import os
import stat
import sys

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from starlette.requests import Request

from pe_builder import build_pe
from pegate import gateway
from pegate.gateway import Settings, create_app
from pegate.policy import Policy

KEY = "k" * 32
OTHER_KEY = "o" * 32
H = {"X-API-Key": KEY}


@pytest.fixture
def make_client(tiny_models_dir, tmp_path):
    clients = []

    def _make(**overrides):
        s = Settings(**{
            "api_keys": (KEY, OTHER_KEY), "models_dir": tiny_models_dir,
            "db_path": tmp_path / "scans.sqlite3", "quarantine_dir": tmp_path / "q",
            "rate_per_minute": 1000, "key_rate_per_minute": 1000, "isolated": False, **overrides,
        })
        c = TestClient(create_app(s))
        c.__enter__()
        clients.append(c)
        return c

    yield _make
    for c in clients:
        c.__exit__(None, None, None)


class FakeScanner:
    """Pins probability/drift so policy routing is tested deterministically."""

    def __init__(self, real, p, drift, signature=None):
        self.manifest, self.p, self.drift, self.calls = real.manifest, p, drift, 0
        self.signature = signature or {"status": "unsigned", "signer": None, "signer_sha256": None,
                                       "timestamp": None, "detail": None}

    def scan(self, data):
        self.calls += 1
        flags = [{"feature": "MinorLinkerVersion", "value": 38.0, "flag": "rare_value"}] if self.drift else []
        return {"malware_probability": self.p, "drift_detected": self.drift, "drift_flags": flags,
                "attributions": [], "base_value": 0.0, "signature": dict(self.signature)}


def fake(client, p, drift=False, signature=None):
    client.app.state.scanner = FakeScanner(client.app.state.scanner, p, drift, signature)
    return client.app.state.scanner


def post(client, data, headers=H, **params):
    return client.post("/scan", content=data, headers=headers, params=params)


# ---- startup / configuration -------------------------------------------------

def test_refuses_to_start_without_keys(tiny_models_dir):
    with pytest.raises(ValueError, match="no API keys"):
        Settings(api_keys=(), models_dir=tiny_models_dir)


def test_refuses_short_keys(tiny_models_dir):
    with pytest.raises(ValueError, match=">= 24"):
        Settings(api_keys=("short",), models_dir=tiny_models_dir)


def test_scanner_built_once_in_lifespan(make_client, monkeypatch):
    built = []
    real = gateway.Scanner
    monkeypatch.setattr(gateway, "Scanner", lambda *a, **k: built.append(1) or real(*a, **k))
    c = make_client()
    for _ in range(3):
        assert post(c, build_pe()).status_code == 200
    assert built == [1]


def test_healthz_is_public_and_reports_pinned_hashes(make_client):
    r = make_client().get("/healthz")
    assert r.status_code == 200 and len(r.json()["drift_stats_sha256"]) == 64


# ---- authentication ------------------------------------------------------------

@pytest.mark.parametrize("headers", [{}, {"X-API-Key": ""}, {"X-API-Key": KEY[:-1] + "x"}, {"X-API-Key": KEY + "x"}])
def test_bad_or_missing_key_401(make_client, headers):
    c = make_client()
    for path in ("/api/scans", "/api/scans/1", "/api/stats"):
        assert c.get(path, headers=headers).status_code == 401
    r = post(c, build_pe(), headers=headers)
    assert r.status_code == 401 and r.json() == {"detail": "invalid or missing API key"}


def test_any_configured_key_accepted(make_client):
    c = make_client()
    assert post(c, build_pe(), headers={"X-API-Key": OTHER_KEY}).status_code == 200


def test_compare_digest_used(monkeypatch, make_client):
    calls = []
    real = gateway.secrets.compare_digest
    monkeypatch.setattr(gateway.secrets, "compare_digest", lambda a, b: calls.append(1) or real(a, b))
    make_client().get("/api/scans", headers=H)
    assert len(calls) == 2  # checked against every configured key, no early exit


# ---- size cap ------------------------------------------------------------------

def test_content_length_over_cap_rejected_before_scan(make_client):
    c = make_client(max_bytes=1000)
    s = fake(c, 0.0)
    assert post(c, b"MZ" + b"\0" * 2000).status_code == 413
    assert s.calls == 0


def test_chunked_body_over_cap_cut_off(make_client):
    c = make_client(max_bytes=1000)
    s = fake(c, 0.0)
    def body():  # no Content-Length -> chunked transfer
        for _ in range(100):
            yield b"A" * 100

    assert post(c, body()).status_code == 413  # TestClient buffers the generator; see next test
    assert s.calls == 0


def test_streaming_read_stops_pulling_at_cap():
    """ASGI level: the server stops receiving once the cap is crossed (11 x 100 B > 1000 B)."""
    pulled = 0

    async def receive():
        nonlocal pulled
        pulled += 1
        return {"type": "http.request", "body": b"A" * 100, "more_body": pulled < 10_000}

    req = Request({"type": "http", "method": "POST", "headers": []}, receive)
    with pytest.raises(HTTPException) as e:
        asyncio.run(gateway.read_capped(req, 1000))
    assert e.value.status_code == 413 and pulled == 11


def test_cap_cannot_exceed_extractor_limit(tiny_models_dir):
    with pytest.raises(ValueError):
        Settings(api_keys=(KEY,), models_dir=tiny_models_dir, max_bytes=64 * 1024 * 1024)


def test_empty_body_400(make_client):
    assert post(make_client(), b"").status_code == 400


# ---- rate limiting -------------------------------------------------------------

def test_rate_limit_429_with_retry_after(make_client):
    c = make_client(rate_per_minute=3)
    codes = [c.get("/api/scans", headers=H).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]
    assert int(c.get("/api/scans", headers=H).headers["Retry-After"]) >= 1


def test_rate_limit_applies_before_auth(make_client):
    c = make_client(rate_per_minute=2)
    codes = [c.get("/api/scans", headers={"X-API-Key": "guess" * 6}).status_code for _ in range(3)]
    assert codes == [401, 401, 429]  # key guessing is throttled too


def test_per_key_bucket_limits_a_key_regardless_of_ip(make_client):
    """IP bucket is wide open; the key's own bucket (SHA-256 of the key) still throttles it,
    so spreading one key over many IPs does not multiply its budget."""
    c = make_client(rate_per_minute=1000, key_rate_per_minute=3)
    codes = [c.get("/api/scans", headers=H).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]
    assert c.get("/api/scans", headers={"X-API-Key": OTHER_KEY}).status_code == 200  # other keys unaffected


def test_rejected_keys_do_not_drain_a_valid_keys_bucket(make_client):
    c = make_client(rate_per_minute=1000, key_rate_per_minute=2)
    for _ in range(5):
        assert c.get("/api/scans", headers={"X-API-Key": "guess" * 6}).status_code == 401
    assert [c.get("/api/scans", headers=H).status_code for _ in range(2)] == [200, 200]


# ---- policy routing + quarantine storage -----------------------------------------

def assert_read_only(path):
    if sys.platform == "win32":
        assert not os.access(path, os.W_OK)
    else:
        assert stat.S_IMODE(path.stat().st_mode) == 0o400


@pytest.mark.parametrize("p,drift,verdict,stored", [
    (0.95, False, "QUARANTINE", True),
    (0.95, True, "QUARANTINE", True),
    (0.50, False, "MANUAL_REVIEW", True),
    (0.05, True, "MANUAL_REVIEW", True),
    (0.05, False, "ALLOW", False),
])
def test_policy_routing_and_storage(make_client, tmp_path, p, drift, verdict, stored):
    c = make_client()
    fake(c, p, drift)
    data = build_pe()
    r = post(c, data)
    body = r.json()
    assert r.status_code == 200
    assert (body["verdict"], body["drift_detected"], body["stored"]) == (verdict, drift, stored)
    path = tmp_path / "q" / hashlib.sha256(data).hexdigest()
    assert path.exists() == stored
    if stored:
        assert path.read_bytes() == data
        assert_read_only(path)


def test_reupload_of_held_file_is_idempotent(make_client, tmp_path):
    c = make_client()
    fake(c, 0.99)
    assert post(c, build_pe()).status_code == 200
    assert post(c, build_pe()).status_code == 200
    assert len(list((tmp_path / "q").iterdir())) == 1


def test_custom_thresholds_honoured(make_client):
    c = make_client(policy=Policy(0.6, 0.7))
    fake(c, 0.65)
    assert post(c, build_pe()).json()["verdict"] == "MANUAL_REVIEW"


# ---- parse outcomes (real scanner) ---------------------------------------------

def test_non_pe_rejected_415_and_recorded(make_client, tmp_path):
    c = make_client()
    r = post(c, b"%PDF-1.7 not a binary")
    assert r.status_code == 415
    assert (r.json()["verdict"], r.json()["reason"], r.json()["stored"]) == ("REJECTED", "not_pe", False)
    assert c.get(f"/api/scans/{r.json()['id']}", headers=H).json()["verdict"] == "REJECTED"
    assert not any((tmp_path / "q").iterdir())


def test_malformed_pe_fails_closed_to_quarantine(make_client, tmp_path):
    c = make_client(isolated=True)  # also exercises the worker-pool path
    data = build_pe(number_of_sections=0xFFFF)
    body = post(c, data).json()
    assert body["verdict"] == "QUARANTINE" and body["reason"] in ("too_many_sections", "malformed")
    assert (tmp_path / "q" / hashlib.sha256(data).hexdigest()).exists()


def test_real_scan_returns_explained_verdict(make_client):
    body = post(make_client(), build_pe(with_imports=True), filename="setup.exe").json()
    assert body["verdict"] in ("ALLOW", "MANUAL_REVIEW", "QUARANTINE")
    assert 0.0 <= body["malware_probability"] <= 1.0
    assert body["attributions"] and {"feature", "shap", "direction"} <= set(body["attributions"][0])
    assert body["sha256"] == hashlib.sha256(build_pe(with_imports=True)).hexdigest()


# ---- history + input hygiene ---------------------------------------------------

def test_history_newest_first_and_lookup(make_client):
    c = make_client()
    ids = [post(c, build_pe(), filename=f"f{i}.exe").json()["id"] for i in range(3)]
    rows = c.get("/api/scans", headers=H, params={"limit": 2}).json()["items"]
    assert [r["id"] for r in rows] == ids[::-1][:2]
    assert c.get(f"/api/scans/{ids[0]}", headers=H).json()["filename"] == "f0.exe"
    assert c.get("/api/scans/999999", headers=H).status_code == 404


@pytest.mark.parametrize("limit", [0, 101, "abc"])
def test_history_limit_validated(make_client, limit):
    assert make_client().get("/api/scans", headers=H, params={"limit": limit}).status_code == 422


def test_filename_is_display_only(make_client, tmp_path):
    c = make_client()
    fake(c, 0.99)
    nasty = "../../etc/passwd\x00\r\n<script>" + "a" * 600
    body = post(c, build_pe(), filename=nasty).json()
    assert "\x00" not in body["filename"] and "\n" not in body["filename"]
    assert len(body["filename"]) == 255
    assert [p.name for p in (tmp_path / "q").iterdir()] == [hashlib.sha256(build_pe()).hexdigest()]


# ---- M6: Authenticode in the decision ---------------------------------------------------------

def sig(status, signer=None):
    return {"status": status, "signer": signer, "signer_sha256": None, "timestamp": None, "detail": None}


@pytest.mark.parametrize("p,drift,signature,verdict,trusted", [
    (0.05, True, sig("valid", "Microsoft Corporation"), "ALLOW", True),           # drift-only lifted
    (0.05, True, sig("valid", "Evil Corp"), "MANUAL_REVIEW", False),              # valid but not allow-listed
    (0.05, True, sig("untrusted", "Microsoft Corporation"), "MANUAL_REVIEW", False),  # name alone is not trust
    (0.50, True, sig("valid", "Microsoft Corporation"), "MANUAL_REVIEW", True),   # score review never lifted
    (0.95, False, sig("valid", "Microsoft Corporation"), "QUARANTINE", True),     # stolen-key case
    (0.01, False, sig("tampered", "Microsoft Corporation"), "QUARANTINE", False),  # modified after signing
])
def test_signature_routing(make_client, p, drift, signature, verdict, trusted):
    c = make_client()
    fake(c, p, drift, signature)
    body = post(c, build_pe()).json()
    assert body["verdict"] == verdict
    assert body["signature"]["trusted_signer"] is trusted
    assert c.get(f"/api/scans/{body['id']}", headers=H).json()["signature"]["status"] == signature["status"]


def test_trusted_signers_configurable(make_client):
    c = make_client(trusted_signers=("PEGate Test Signer",))
    fake(c, 0.05, True, sig("valid", "Microsoft Corporation"))
    assert post(c, build_pe()).json()["verdict"] == "MANUAL_REVIEW"
