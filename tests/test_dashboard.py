"""Dashboard + telemetry API: auth, pagination, live stats, XSS hygiene, security headers."""

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pe_builder import build_pe
from pegate import gateway
from pegate.gateway import Settings, create_app

KEY = "k" * 32
H = {"X-API-Key": KEY}
STATIC = Path(gateway.__file__).parent / "static"
XSS = '<img src=x onerror=alert(1)>"\'</script>'


@pytest.fixture
def client(tiny_models_dir, tmp_path):
    s = Settings(api_keys=(KEY,), models_dir=tiny_models_dir, db_path=tmp_path / "s.sqlite3",
                 quarantine_dir=tmp_path / "q", rate_per_minute=10_000, key_rate_per_minute=10_000,
                 isolated=False)
    with TestClient(create_app(s)) as c:
        yield c


def upload(c, data=None, name="a.exe"):
    return c.post("/scan", content=data if data is not None else build_pe(), headers=H, params={"filename": name})


# ---- page + static assets ------------------------------------------------------------

def test_dashboard_page_is_public_and_data_free(client):
    r = client.get("/")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    assert '<script src="/static/app.js"' in r.text
    assert "<script>" not in r.text and "style=" not in r.text  # nothing inline (CSP-compatible)


def test_static_assets_served_with_correct_types(client):
    assert client.get("/static/app.js").headers["content-type"].startswith(("text/javascript", "application/javascript"))
    assert client.get("/static/style.css").headers["content-type"].startswith("text/css")


def test_api_docs_disabled(client):
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


# ---- auth on telemetry ---------------------------------------------------------------

@pytest.mark.parametrize("path", ["/api/scans", "/api/scans/1", "/api/stats"])
def test_telemetry_requires_key(client, path):
    assert client.get(path).status_code == 401
    assert client.get(path, headers={"X-API-Key": "x" * 32}).status_code == 401


def test_no_key_material_in_frontend():
    js = (STATIC / "app.js").read_text()
    assert KEY not in js
    assert "localStorage" not in js and "document.cookie" not in js
    assert "sessionStorage" in js


# ---- stats are live, not synthesised -------------------------------------------------

def test_stats_empty_then_reflect_real_scans(client):
    s = client.get("/api/stats", headers=H).json()
    assert s["total"] == 0 and s["by_verdict"] == {} and s["latency_ms"]["p50"] is None
    upload(client)
    upload(client, b"plain text, not a PE")
    s = client.get("/api/stats", headers=H).json()
    assert s["total"] == 2
    assert s["by_verdict"].get("REJECTED") == 1 and s["parse_error_reasons"] == {"not_pe": 1}
    assert sum(s["by_verdict_since"].values()) == 2
    assert s["latency_ms"]["window"] == 2 and s["latency_ms"]["p50"] > 0
    assert s["policy"] == {"review_threshold": 0.2, "quarantine_threshold": 0.9}
    assert len(s["model"]["sha256"]) == 64


# ---- pagination --------------------------------------------------------------------

def test_keyset_pagination_walks_all_rows_once(client):
    ids = [upload(client, name=f"f{i}.exe").json()["id"] for i in range(7)]
    seen, before = [], None
    while True:
        params = {"limit": 3} | ({"before": before} if before else {})
        page = client.get("/api/scans", headers=H, params=params).json()
        assert len(page["items"]) <= 3
        seen += [r["id"] for r in page["items"]]
        before = page["next_before"]
        if before is None:
            break
    assert seen == ids[::-1]


@pytest.mark.parametrize("params", [{"limit": 0}, {"limit": 101}, {"limit": "x"}, {"before": 0}, {"before": "x"}])
def test_pagination_params_validated(client, params):
    assert client.get("/api/scans", headers=H, params=params).status_code == 422


def test_max_page_is_capped(client):
    for i in range(3):
        upload(client, name=f"{i}")
    assert len(client.get("/api/scans", headers=H, params={"limit": 100}).json()["items"]) == 3


# ---- stored XSS ----------------------------------------------------------------------

def test_hostile_filename_returned_as_inert_json(client):
    sid = upload(client, name=XSS).json()["id"]
    r = client.get(f"/api/scans/{sid}", headers=H)
    assert r.headers["content-type"] == "application/json"
    assert r.json()["filename"] == XSS  # stored verbatim as data; escaping is the renderer's job
    assert XSS not in client.get("/").text  # never templated into HTML server-side


def test_frontend_uses_no_html_sinks():
    js = (STATIC / "app.js").read_text()
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                 "new Function", "setAttribute(\"on", "srcdoc"):
        assert sink not in js, sink
    assert re.search(r"textContent\s*=", js)
    assert "setTimeout(\"" not in js and "setInterval(\"" not in js  # no string-eval timers


# ---- security headers ------------------------------------------------------------------

@pytest.mark.parametrize("method,path,headers", [
    ("get", "/", {}), ("get", "/static/app.js", {}), ("get", "/healthz", {}),
    ("get", "/api/stats", H), ("get", "/api/stats", {}),           # success and 401
    ("get", "/api/scans/424242", H), ("get", "/nope", {}),          # 404s
])
def test_security_headers_on_every_response(client, method, path, headers):
    r = getattr(client, method)(path, headers=headers)
    csp = r.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["referrer-policy"] == "no-referrer"


def test_api_responses_not_cached(client):
    assert client.get("/api/stats", headers=H).headers["cache-control"] == "no-store"
    assert upload(client).headers["cache-control"] == "no-store"
