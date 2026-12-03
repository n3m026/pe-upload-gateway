# Architecture

## Components

```mermaid
flowchart TB
    subgraph offline["Offline (developer machine)"]
        DS[("Malware_Classification.csv<br/>216,352 rows, SHA-256 pinned")] --> CL["ml/dataset.clean<br/>drop malformed + conflicting<br/>dedup exact feature vectors"]
        CL --> SP["ml/dataset.holdout_split<br/>grouped, stratified 80/20"]
        SP --> TR["ml/train<br/>5 pipelines, StandardScaler<br/>5-fold grouped CV"]
        SP --> CA["ml/calibrate<br/>drift stats + policy grid"]
        TR --> ART[("models/<br/>model.json + scaler.json<br/>manifest.json (SHA-256)")]
        CA --> ART2[("models/drift_stats.json<br/>SHA-256 pinned in manifest")]
        TR --> REP["reports/benchmark.md"]
        CA --> REP2["reports/policy_eval.md"]
    end

    subgraph runtime["Runtime container (uid 10001, read-only rootfs)"]
        GW["gateway.py (FastAPI)<br/>rate limit, API key, size cap"]
        WP["extractor.py worker pool<br/>pefile + authenticode.py<br/>2 spawn workers, 5 s kill, RLIMIT_AS 1 GiB"]
        SC["scanner.py<br/>XGBoost JSON booster + native TreeSHAP + drift"]
        PO["policy.py<br/>ALLOW / MANUAL_REVIEW / QUARANTINE"]
        DB[("SQLite hash-chained scan log<br/>/app/data")]
        QS[("Quarantine store<br/>/app/quarantine/{sha256}, 0400")]
        UI["static/ dashboard<br/>(CSP self-only)"]
        GW --> WP --> SC --> PO
        GW --> DB
        GW --> QS
        UI -- "/api/* + X-API-Key" --> GW
    end

    ART -- "read-only mount, verified at startup" --> SC
    ART2 -- "read-only mount, verified at startup" --> SC
```

## Request flow: `POST /scan`

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant G as Gateway (FastAPI)
    participant W as Parser worker (pefile)
    participant M as XGBoost + SHAP + drift
    participant P as Policy
    participant D as SQLite
    participant Q as Quarantine store

    C->>G: POST /scan?filename=… (raw bytes, X-API-Key)
    G->>G: token bucket (per IP), 429 if empty
    G->>G: compare_digest(sha256(key)) vs every key, 401 on miss
    G->>G: token bucket (per sha256(key)), 429 if empty
    G->>G: acquire concurrency slot (max 4)
    G->>G: Content-Length > 32 MiB? 413<br/>stream and count bytes, abort at 32 MiB with 413
    G->>G: MZ + PE\0\0 signature? if not: REJECTED (415)
    G->>W: bytes (AsyncResult.get(timeout = 5 s))
    alt parse OK
        W-->>G: 54 features in schema order
        G->>W: same bytes, target = authenticode.inspect
        W-->>G: signature status (unsigned / valid / untrusted / invalid / tampered) + signer
        G->>M: features
        M-->>G: P(malware), top-k SHAP (log-odds), drift flags
        G->>P: decide(p, drift_detected)
        P-->>G: ALLOW | MANUAL_REVIEW | QUARANTINE
    else malformed / caps exceeded / timeout / memory limit / cert padding (CVE-2013-3900)
        W-->>G: PEParseError(reason)
        G->>P: decide_parse_error(reason)
        P-->>G: QUARANTINE (fail closed)
    end
    opt verdict is MANUAL_REVIEW or QUARANTINE
        G->>Q: write {sha256}, O_EXCL, mode 0400
    end
    G->>D: BEGIN IMMEDIATE; read head; insert row + prev_hash; row_hash = SHA-256(stored row); COMMIT
    G-->>C: 200 JSON verdict (415 for REJECTED)
```

## Policy

```mermaid
flowchart LR
    S{{"Parsed?"}} -- "no: not_pe" --> R["REJECTED (415)"]
    S -- "no: malformed / timeout / caps / CVE-2013-3900" --> Q["QUARANTINE"]
    S -- yes --> T{"signature tampered?"}
    T -- yes --> Q
    T -- no --> H{"p >= 0.90?"}
    H -- yes --> Q
    H -- no --> L{"p >= 0.20?"}
    L -- yes --> MR["MANUAL_REVIEW"]
    L -- no --> DR{"drift flag?"}
    DR -- yes --> TS{"valid signature from<br/>trusted signer?"}
    TS -- no --> MR
    TS -- yes --> A
    DR -- no --> A["ALLOW"]
```

Drift is checked only on the low-score branch, and only to raise the verdict. It never moves a file out of
`QUARANTINE`. The thresholds come from `reports/policy_eval.md`.

## Dashboard data flow

```mermaid
flowchart LR
    B["Browser<br/>index.html + app.js + style.css<br/>(no inline code)"] -- "GET /api/stats<br/>GET /api/scans?limit&before<br/>GET /api/scans/{id}" --> G["Gateway"]
    G -- "SELECT … (bound params,<br/>keyset pagination ≤ 100)" --> D[("SQLite")]
    B -. "key in sessionStorage only" .- B
```

`GET /` serves static files that hold no data. Every number on screen comes from the keyed `/api` routes,
which read SQLite directly; nothing is cached or computed in the browser beyond formatting.

## Deployment

| Setting (`docker-compose.yml`) | Value |
|---|---|
| Image | Multi-stage build on `python:3.12-slim-bookworm@sha256:44cf…`. Deps from `requirements.txt` (pinned closure, `xgboost-cpu`). No pip in the runtime image |
| User | `10001:10001` |
| Filesystem | `read_only: true`. `tmpfs: /tmp`. Writable named volumes only for `/app/data` (SQLite) and `/app/quarantine` |
| Model | `./models:/app/models:ro`, SHA-256 verified at startup. Missing or tampered artifacts mean the gateway won't start |
| Privileges | `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit: 256`, `mem_limit: 3g`, `init: true` |
| Network | `127.0.0.1:8000` only. TLS belongs in a reverse proxy in front |
| Health | `HEALTHCHECK` → `GET /healthz` (shows the model and drift-stats hashes) |

## Source map

| Path | Responsibility |
|---|---|
| `src/pegate/features.py` | The 54-feature schema (the order is the model contract) |
| `src/pegate/ml/dataset.py` | Load, validate, dedup, grouped split |
| `src/pegate/ml/train.py` | Benchmark 5 models, export the winner plus manifest |
| `src/pegate/ml/calibrate.py` | Drift stats (no retrain) and policy threshold grid |
| `src/pegate/ml/artifact.py` | SHA-256 verified save/load |
| `src/pegate/ml/drift.py` | Training-split drift statistics and per-file flags |
| `src/pegate/extractor.py` | Hardened pefile extraction and the isolated worker pool |
| `src/pegate/explain.py` | Exact TreeSHAP from XGBoost's C++ core (`pred_contribs`), log-odds, additive |
| `src/pegate/authenticode.py` | Authenticode verification (digest, signature, chain, timestamps) on `cryptography` + `asn1crypto` + `mscerts` |
| `src/pegate/scanner.py` | Bytes → features → P(malware) + SHAP + drift |
| `src/pegate/policy.py` | 3-tier decision |
| `src/pegate/gateway.py` | HTTP API, auth, limits, storage, security headers |
| `src/pegate/db.py` | SQLite hash-chained audit log (`BEGIN IMMEDIATE`), chain verification, pagination, aggregates |
| `src/pegate/static/` | Dashboard (vanilla JS, `textContent`-only rendering) |
| `src/pegate/ml/adversarial.py` | Feature-space evasion benchmark (`scripts/eval_adversarial.py`) |
| `scripts/eval_signer_policy.py` | M6 measurement: verdicts on real signed software with and without signer trust |
| `scripts/verify_audit_log.py` | Verifies the audit hash chain; `--expect-head` catches truncation |
| `scripts/extract_corpus.py` | Labeled PE folders → training CSV via the gateway's own extractor |
| `scripts/migrate_joblib_model.py` | One-off offline conversion of a legacy pickled model to JSON |
| `scripts/container_smoke.sh` | Checks the hardening claims inside the running container |
