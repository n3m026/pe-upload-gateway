"""Hardened upload gateway.

    PEGATE_API_KEYS=<key1>,<key2> uvicorn --factory pegate.gateway:create_app

POST /scan       raw request body = the file (Content-Type: application/octet-stream),
                 optional ?filename=. Returns the verdict JSON.
GET  /api/scans?limit=&before=   scan history, newest first, keyset-paginated (limit <= 100)
GET  /api/scans/{id}             one scan
GET  /api/stats                  verdict/drift/latency aggregates from SQLite + active policy
GET  /                           analyst dashboard (static; data only via the keyed /api routes)
GET  /healthz                    liveness + pinned artifact hashes (no auth)

Request order on protected routes: rate limit (per client IP, so key guessing is
throttled too) -> API key -> concurrency slot -> capped streaming read -> scan.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
import secrets
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from pegate import db, extractor
from pegate.extractor import PEParseError
from pegate.policy import MANUAL_REVIEW, QUARANTINE, REJECTED, Policy
from pegate.ratelimit import TokenBucket
from pegate.scanner import Scanner

log = logging.getLogger("pegate.gateway")
MIN_KEY_LENGTH = 24
HELD = (QUARANTINE, MANUAL_REVIEW)  # verdicts whose bytes are retained for analysts
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")

STATIC_DIR = Path(__file__).parent / "static"
SECURITY_HEADERS = {
    # No inline script/style anywhere; the UI only talks to its own origin.
    "Content-Security-Policy": ("default-src 'none'; script-src 'self'; style-src 'self'; "
                                "connect-src 'self'; img-src 'self'; base-uri 'none'; "
                                "form-action 'none'; frame-ancestors 'none'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


@dataclass(frozen=True)
class Settings:
    api_keys: tuple[str, ...]
    models_dir: Path = Path("models")
    db_path: Path = Path("var/scans.sqlite3")
    quarantine_dir: Path = Path("var/quarantine")
    max_bytes: int = extractor.MAX_FILE_BYTES
    rate_per_minute: int = 60       # per client IP, checked before auth
    key_rate_per_minute: int = 60   # per SHA-256(api key), checked after auth: one key on many IPs
    # Signer names (certificate O, else CN) whose *valid* Authenticode signatures lift drift-only review.
    trusted_signers: tuple[str, ...] = ("Microsoft Corporation",)
    max_concurrent_scans: int = 4
    policy: Policy = field(default_factory=Policy)
    isolated: bool = True

    def __post_init__(self):
        if not self.api_keys:
            raise ValueError("no API keys configured (PEGATE_API_KEYS); refusing to start")
        if any(len(k) < MIN_KEY_LENGTH for k in self.api_keys):
            raise ValueError(f"every API key must be >= {MIN_KEY_LENGTH} characters")
        if not 0 < self.max_bytes <= extractor.MAX_FILE_BYTES:
            raise ValueError(f"max_bytes must be in (0, {extractor.MAX_FILE_BYTES}]")

    @classmethod
    def from_env(cls) -> Settings:
        env = os.environ
        return cls(
            api_keys=tuple(k.strip() for k in env.get("PEGATE_API_KEYS", "").split(",") if k.strip()),
            models_dir=Path(env.get("PEGATE_MODELS_DIR", "models")),
            db_path=Path(env.get("PEGATE_DB", "var/scans.sqlite3")),
            quarantine_dir=Path(env.get("PEGATE_QUARANTINE_DIR", "var/quarantine")),
            rate_per_minute=int(env.get("PEGATE_RATE_PER_MINUTE", "60")),
            key_rate_per_minute=int(env.get("PEGATE_KEY_RATE_PER_MINUTE", "60")),
            trusted_signers=tuple(s.strip() for s in env.get("PEGATE_TRUSTED_SIGNERS", "Microsoft Corporation")
                                  .split(",") if s.strip()),
            policy=Policy(float(env.get("PEGATE_REVIEW_THRESHOLD", Policy.review_threshold)),
                          float(env.get("PEGATE_QUARANTINE_THRESHOLD", Policy.quarantine_threshold))),
        )


def _digest(s: str) -> bytes:
    return hashlib.sha256(s.encode()).digest()


def clean_filename(name: str | None) -> str | None:
    """Display-only label: control chars stripped, length capped. Never used as a path."""
    if not name:
        return None
    return _CONTROL.sub("", name)[:255] or None


def store_held(quarantine_dir: Path, sha256: str, data: bytes) -> Path:
    """Write bytes to <dir>/<sha256>, created read-only (0o400; read-only attribute on Windows).
    Content-addressed and O_EXCL, so re-uploads are idempotent and no name is attacker-chosen."""
    if not _SHA256_HEX.fullmatch(sha256):
        raise ValueError("invalid sha256")
    path = quarantine_dir / sha256
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags, 0o400)
    except FileExistsError:
        return path
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return path


async def read_capped(request: Request, max_bytes: int) -> bytes:
    """Reject on Content-Length first, then count streamed bytes: chunked bodies and lying
    headers are cut off as soon as they pass the cap, before the rest is buffered."""
    declared = request.headers.get("content-length")
    if declared is not None:
        if not declared.isdigit():
            raise HTTPException(400, "invalid Content-Length")
        if int(declared) > max_bytes:
            raise HTTPException(413, f"file exceeds {max_bytes} bytes")
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > max_bytes:
            raise HTTPException(413, f"file exceeds {max_bytes} bytes")
    if not buf:
        raise HTTPException(400, "empty body")
    return bytes(buf)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    key_digests = [_digest(k) for k in settings.api_keys]
    limiter = TokenBucket(settings.rate_per_minute)
    key_limiter = TokenBucket(settings.key_rate_per_minute)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # Verify model + drift stats before touching any state: no verified model, no service.
        app.state.scanner = Scanner(settings.models_dir, isolated=settings.isolated)  # once per process
        db.init(settings.db_path)
        settings.quarantine_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        app.state.slots = asyncio.Semaphore(settings.max_concurrent_scans)
        yield
        extractor.shutdown_pool()

    # Interactive docs are off: Swagger UI needs third-party scripts the CSP forbids.
    app = FastAPI(title="pe-upload-gateway", version="2.0.0", lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.update(SECURITY_HEADERS)
        if request.url.path.startswith("/api/") or request.url.path == "/scan":
            response.headers["Cache-Control"] = "no-store"
        return response

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/", include_in_schema=False)
    def dashboard():
        return FileResponse(STATIC_DIR / "index.html")

    def throttle(bucket: TokenBucket, key: str) -> None:
        wait = bucket.acquire(key)
        if wait:
            raise HTTPException(429, "rate limit exceeded", headers={"Retry-After": str(int(wait) + 1)})

    def rate_limit(request: Request) -> None:
        throttle(limiter, request.client.host if request.client else "unknown")

    def require_key(request: Request) -> None:
        supplied = _digest(request.headers.get("x-api-key", ""))
        # Fixed-length digests + compare_digest against every key: no early exit, no length leak.
        ok = False
        for d in key_digests:
            ok |= secrets.compare_digest(supplied, d)
        if not ok:
            raise HTTPException(401, "invalid or missing API key")
        throttle(key_limiter, supplied.hex())  # bucket per SHA-256(key); the raw key is never stored

    protected = [Depends(rate_limit), Depends(require_key)]

    @app.get("/healthz")
    def healthz(request: Request):
        m = request.app.state.scanner.manifest
        return {"status": "ok", "model": m["model_name"], "model_sha256": m["sha256"],
                "drift_stats_sha256": m["drift_stats_sha256"]}

    @app.post("/scan", dependencies=protected)
    async def scan(request: Request, filename: str | None = Query(None, max_length=1024)):
        async with request.app.state.slots:  # bounds in-flight upload memory
            data = await read_capped(request, settings.max_bytes)
            sha256 = hashlib.sha256(data).hexdigest()
            started = datetime.now(timezone.utc)
            result, reason = None, None
            try:
                result = await run_in_threadpool(request.app.state.scanner.scan, data)
                sig = result["signature"]
                sig["trusted_signer"] = sig["status"] == "valid" and sig["signer"] in settings.trusted_signers
                verdict = settings.policy.decide(result["malware_probability"], result["drift_detected"],
                                                 sig["status"], sig["trusted_signer"])
            except PEParseError as e:
                reason = e.reason
                verdict = settings.policy.decide_parse_error(e.reason)

            stored = verdict in HELD
            if stored:
                await run_in_threadpool(store_held, settings.quarantine_dir, sha256, data)
            total_ms = (datetime.now(timezone.utc) - started).total_seconds() * 1000
            manifest = request.app.state.scanner.manifest
            row = {
                "ts": started.isoformat(timespec="milliseconds"),
                "sha256": sha256,
                "filename": clean_filename(filename),
                "size_bytes": len(data),
                "verdict": verdict,
                "reason": reason,
                "malware_probability": result["malware_probability"] if result else None,
                "drift_detected": bool(result and result["drift_detected"]),
                "drift_flags": result["drift_flags"] if result else None,
                "attributions": result["attributions"] if result else None,
                "signature": result["signature"] if result else None,
                "model_sha256": manifest["sha256"],
                "review_threshold": settings.policy.review_threshold,
                "quarantine_threshold": settings.policy.quarantine_threshold,
                "stored": int(stored),
                "client": request.client.host if request.client else None,
                "total_ms": total_ms,
            }
            scan_id = await run_in_threadpool(db.insert, settings.db_path, row)
        log.info("scan id=%s sha256=%s verdict=%s reason=%s", scan_id, sha256, verdict, reason)
        body = {"id": scan_id, **row, "stored": stored,
                "base_value": result["base_value"] if result else None}
        return JSONResponse(body, status_code=415 if verdict == REJECTED else 200)

    @app.get("/api/scans", dependencies=protected)
    async def scans(limit: int = Query(25, ge=1, le=db.MAX_PAGE), before: int | None = Query(None, ge=1)):
        return await run_in_threadpool(db.page, settings.db_path, limit, before)

    @app.get("/api/scans/{scan_id}", dependencies=protected)
    async def scan_by_id(scan_id: int):
        row = await run_in_threadpool(db.get, settings.db_path, scan_id)
        if row is None:
            raise HTTPException(404, "scan not found")
        return row

    @app.get("/api/stats", dependencies=protected)
    async def stats(request: Request):
        since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="milliseconds")
        out = await run_in_threadpool(db.stats, settings.db_path, since)
        m = request.app.state.scanner.manifest
        out["policy"] = {"review_threshold": settings.policy.review_threshold,
                         "quarantine_threshold": settings.policy.quarantine_threshold}
        out["model"] = {"name": m["model_name"], "sha256": m["sha256"],
                        "drift_stats_sha256": m["drift_stats_sha256"]}
        out["max_upload_bytes"] = settings.max_bytes
        return out

    return app
