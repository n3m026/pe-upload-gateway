# pe-upload-gateway

[![ci](https://github.com/n3m026/pe-upload-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/n3m026/pe-upload-gateway/actions/workflows/ci.yml)

A hardened file-upload security gateway that statically analyses Windows PE files (`.exe`/`.dll`)
before they are accepted. Uploaded bytes are parsed with `pefile` in an isolated worker process
and are **never executed**. An XGBoost model, served from its native JSON format with no pickle anywhere in the
server, scores 54 header and structure features. Exact TreeSHAP from XGBoost's own C++ core explains every
verdict, a 3-tier policy decides `ALLOW`, `MANUAL_REVIEW` or `QUARANTINE`, and every decision is appended to a
SHA-256 hash-chained audit log. Authenticode signatures are cryptographically verified, so a
vendor-signed file patched after signing is quarantined, and a verified trusted signer can clear drift-only reviews.

Repository: <https://github.com/n3m026/pe-upload-gateway> ·
[Architecture](ARCHITECTURE.md) · [Threat model (STRIDE)](THREAT_MODEL.md)

**What it is not:** a network firewall, a sandbox, or an antivirus replacement. It does not unpack
archives or packed executables, and it is not robust to adaptive adversarial manipulation of PE headers
(see [Limitations](#limitations)).

## Results

Every number below is produced by a script in this repository. The generated reports are in [reports/](reports/).
Positive class = **malware** throughout.

**Dataset audit** ([reports/benchmark.md](reports/benchmark.md)). The public 54-feature PE dataset
(216,352 rows) contained **24.94 % exact duplicate feature vectors**. 267 rows sat in groups whose identical
vectors carried conflicting labels, and 2 rows were malformed. After cleaning: **162,301 rows** (88,966 malware / 73,335 benign).

**Model selection.** Five classifiers, each inside `Pipeline(StandardScaler, model)`, were selected by 5-fold
grouped CV PR-AUC on the training split. XGBoost won. The hold-out split (32,461 rows) was scored once:

| Model | Precision | Recall | F1 | ROC-AUC | PR-AUC | FPR | p50 / p99 latency (1 file) |
|---|---|---|---|---|---|---|---|
| **XGBoost (deployed)** | **0.9881** | **0.9870** | **0.9875** | **0.9988** | **0.9991** | **1.45 %** | **3.0 / 9.3 ms** |
| RandomForest | 0.9863 | 0.9867 | 0.9865 | 0.9987 | 0.9989 | 1.66 % | 40.4 / 92.5 ms |
| KNN | 0.9752 | 0.9667 | 0.9709 | 0.9888 | 0.9868 | 2.99 % | 8.7 / 10.8 ms |
| LogisticRegression | 0.9186 | 0.9511 | 0.9346 | 0.9752 | 0.9690 | 10.23 % | 0.8 / 1.6 ms |
| LinearSVC | 0.9123 | 0.9532 | 0.9323 | 0.9725 | 0.9630 | 11.11 % | 1.0 / 1.9 ms |

Latency is single-file `predict_proba` including the scaler, on a Windows 11 laptop.

**How much the evaluation protocol mattered** (RandomForest F1): 0.9925 with v1-style random split on
duplicated data → 0.9884 after dedup → **0.9865 with dedup + grouped split**. The drop is small but real.
The v1 prototype's unscaled LinearSVC "41 % accuracy" was a preprocessing bug; with scaling it reaches F1 0.93.

**3-tier policy on the hold-out split** ([reports/policy_eval.md](reports/policy_eval.md)), with thresholds
review 0.20 / quarantine 0.90: **0.61 %** of malware allowed, **0.40 %** of benign quarantined (down from
1.45 % at a single 0.5 cut), and **3.87 %** of files routed to manual review.

**Real Windows 11 binaries** ([reports/windows_sanity.md](reports/windows_sanity.md)). 17 stock binaries
were scanned: System32 P(malware) 0.007–0.093, SysWOW64 0.046–0.83. **Every one is drift-flagged**; see
[Limitations](#limitations).

**Signature-aware policy on real software** ([reports/signer_policy_eval.md](reports/signer_policy_eval.md)).
8,542 stock PE files from `C:\Windows\System32` and `C:\Program Files` (all benign) were scanned with and without
Authenticode trust (trusted signer: `Microsoft Corporation`):

| Policy | ALLOW | MANUAL_REVIEW | QUARANTINE |
|---|---|---|---|
| Without signature trust | 23.1 % | 76.6 % | 0.3 % (26 files) |
| **With Authenticode verification** | **40.1 %** | **59.6 %** | 0.3 % (26 files) |

Review load fell by 17 points, and no stock file was marked tampered. 4,408 of the files carry no embedded
signature: Windows signs many OS files through `.cat` catalogs, which a standalone upload doesn't include.
The verifier agrees with the independent `signify` library on 3,706 of 3,710 embedded-signed binaries; the 4
differences are all stricter (3 expired certificates without a verifiable timestamp, 1 MD5 digest).
The 26 score-based quarantines of stock software are real false positives of the dated model.

**Extraction speed** (same laptop): in-process feature extraction took 17 ms (`notepad.exe`, 352 KB)
to 71 ms (`shell32.dll`, 8 MB). The isolated worker pool added 0–15 ms on top. End-to-end HTTP scans took
98–256 ms in a live smoke test.

## Quick start

### Local (Python 3.12)

```powershell
git clone https://github.com/n3m026/pe-upload-gateway; cd pe-upload-gateway
python -m venv .venv; .venv\Scripts\Activate.ps1          # Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
pytest                                                     # 198 tests; no dataset or model needed

# Model (the dataset is not committed; the script verifies its SHA-256)
python scripts/fetch_dataset.py --local path\to\Malware_Classification.csv
python -m pegate.ml.train        # ~19 min: benchmark report + models/model.json + scaler.json + manifest
python -m pegate.ml.calibrate    # ~45 s: drift_stats.json (pinned) + policy_eval report
python scripts/eval_adversarial.py   # ~60 s: evasion under functionality-preserving edits
python scripts/eval_signer_policy.py # Windows, ~30 min: verdicts on real signed software
python -m pegate.sanity          # Windows only: scan stock system binaries, write drift report

$env:PEGATE_API_KEYS = python -c "import secrets; print(secrets.token_urlsafe(32))"
uvicorn --factory pegate.gateway:create_app --port 8000
```

Open <http://127.0.0.1:8000/> for the dashboard and enter the key. To scan from the command line:

```powershell
curl.exe -X POST "http://127.0.0.1:8000/scan?filename=notepad.exe" -H "X-API-Key: $env:PEGATE_API_KEYS" --data-binary "@C:\Windows\System32\notepad.exe"
```

### Docker (hardened)

```bash
cp .env.example .env              # set PEGATE_API_KEYS (>= 24 chars)
# models/ must hold model.json, scaler.json, manifest.json and drift_stats.json (from the train + calibrate steps)
docker compose up -d --build --wait
bash scripts/container_smoke.sh   # checks the hardening claims inside the running container
```

Without `models/` the container refuses to start: `model artifacts missing in /app/models … Refusing to
start without a verified model.` CI checks this on every push.

## API

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /scan?filename=` | key | Raw body = file. Returns the verdict, P(malware), top-k SHAP reasons and drift flags. 415 for non-PE |
| `GET /api/scans?limit=&before=` | key | Scan log, newest first, keyset pagination (`limit` ≤ 100) |
| `GET /api/scans/{id}` | key | A single scan |
| `GET /api/stats` | key | Verdict, drift, parser-rejection and latency aggregates, plus the active policy |
| `GET /` | none | Analyst dashboard (static; data comes only from the keyed `/api` routes) |
| `GET /healthz` | none | Liveness, plus the pinned model and drift-stats hashes |

## Policy

| Condition | Verdict |
|---|---|
| Authenticode signature present but the file or signature was altered after signing (`tampered`) | `QUARANTINE`, whatever the score |
| `p ≥ 0.90` | `QUARANTINE` (the drift flag is attached, never downgraded) |
| `0.20 ≤ p < 0.90`, or `p < 0.20` **with** a drift flag and no verified trusted signer | `MANUAL_REVIEW` |
| `p < 0.20` with a drift flag, **and** a valid signature from a trusted signer (`PEGATE_TRUSTED_SIGNERS`) | `ALLOW` |
| `p < 0.20`, no drift | `ALLOW` |
| Has `MZ`/`PE` headers but can't be parsed (malformed, caps exceeded, 5 s timeout, memory limit), or carries data smuggled in its Authenticode certificate padding (CVE-2013-3900) | `QUARANTINE` (fails closed) |
| Not a PE file | `REJECTED` (HTTP 415) |

Held files (`MANUAL_REVIEW` and `QUARANTINE`) are stored as `quarantine/<sha256>` with mode `0o400`.
A property test checks all 1,001 scores from 0.000 to 1.000 and confirms a drift flag never lowers a verdict.

## Security controls

Full analysis: [THREAT_MODEL.md](THREAT_MODEL.md). In short:

- **Parsing:** 32 MiB streaming cap enforced before buffering · `MZ`/`PE\0\0` check before pefile ·
  caps on sections (96), resources and imports · separate worker process with a 5 s wall-clock kill,
  `RLIMIT_AS` 1 GiB and `RLIMIT_CPU` 500 s per worker lifetime (Linux), workers recycled after 50 tasks (≤ 250 s CPU) ·
  CVE-2013-3900 `WIN_CERTIFICATE` padding audit (0 false positives on 1,267 real signed binaries) ·
  truncation and mutation fuzz tests.
- **Integrity:** dataset, model (`model.json`), scaler (`scaler.json`) and drift stats are all SHA-256 pinned and
  verified **before** parsing; nothing is unpickled, and the image contains no joblib, shap or scikit-learn. The
  gateway refuses to start on a mismatch or a missing file.
- **Authenticode:** signature, file digest and certificate chain verified in the isolated worker against Microsoft's root
  program (`mscerts`) plus optional `PEGATE_EXTRA_TRUSTED_ROOTS`, with codeSigning usage and verified RFC 3161 /
  countersignature timestamps. A trusted signer can only clear drift-only reviews, never a score-based verdict.
- **Audit log:** every scan row carries `prev_hash` and `row_hash`, appended under `BEGIN IMMEDIATE` (no forks;
  8 threads × 40 concurrent inserts tested). `python scripts/verify_audit_log.py var/scans.sqlite3 --expect-head <hex>`
  detects modified, deleted, inserted or truncated rows (record the head from `GET /api/stats` → `audit.head`).
- **API:** API keys (≥ 24 chars, constant-time digest compare) · two token buckets: per IP before auth and per
  SHA-256(key) after auth ·
  bound SQL parameters · keyset pagination capped at 100.
- **Dashboard:** `textContent`-only rendering (a test bans HTML sinks) · CSP `default-src 'none'; script-src 'self'`
  without `unsafe-*` · `X-Frame-Options: DENY`, `nosniff`, `no-referrer` · key kept in `sessionStorage` only.
- **Container:** uid 10001, read-only rootfs, `cap_drop: ALL`, `no-new-privileges`, writable volumes only for
  SQLite and quarantine, models mounted read-only, base image pinned by digest, no pip in the image.

### CI and security scanning

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on every push and pull request, with actions pinned
by commit SHA and `permissions: contents: read`:

1. **pytest** on `ubuntu-latest` (the 4 Windows-binary checks skip there). This includes the
   POSIX-only checks that keep a 2 GiB allocation inside the worker's 1 GiB `RLIMIT_AS` and that verify the `0o400` quarantine mode.
2. **Bandit** (`bandit -c pyproject.toml -r src scripts`): no issues. Three `# nosec` markers are triaged inline:
   a fixed-argv `subprocess` call to the Kaggle CLI, and a SQL insert whose column names are code constants.
3. **Container:** Docker build; a fail-closed check with no model; then `docker compose up --wait` followed by
   [`scripts/container_smoke.sh`](scripts/container_smoke.sh). Its 18 checks cover uid 10001, read-only rootfs and models mount,
   `CapEff` = 0, `NoNewPrivs` = 1, worker `RLIMIT_AS`/`RLIMIT_CPU` read from `/proc/<pid>/limits`, the 413 cap,
   401 auth, the CSP header, fail-closed on a corrupt PE, `0400` + uid 10001 on the quarantined file, no pickle-based
   model libraries in the image, an intact audit-log hash chain, Authenticode verification in-container (a test-CA
   signature reported `untrusted`), and a signed file patched by one byte being quarantined.
4. **Trivy** image scan and filesystem scan (vulnerabilities, secrets, Dockerfile misconfiguration), failing on
   `HIGH`/`CRITICAL`. `ignore-unfixed: true` is deliberate: a CVE with no released fix cannot be remediated by an
   upgrade, so it is tracked rather than allowed to block every build. Fixable findings fail CI. The first run
   failed on 6 fixable HIGH findings in Debian packages (3 CVEs across libpam, zlib and libzstd). Applying
   security updates over the pinned base fixed them.

## Evaluation protocol

- `legitimate == 0` is remapped to `is_malware = 1`, so precision, recall and PR-AUC measure malware detection.
- Rows with malformed values and rows whose identical feature vectors carry conflicting labels are dropped.
  Exact duplicate vectors are removed, and every dropped row is counted in the report.
- **Grouped split.** The dataset has no family labels. As a proxy, rows sharing a coarse structural signature
  (`Machine`, code/data sizes, section/import/export/resource counts) stay on one side of every split.
  The largest group holds 11,289 samples of one polymorphic family.
- The model is selected on CV only, and the hold-out set is scored once. No hyperparameter search was run; settings are fixed in `ml/train.py`.

## Limitations

- **Temporal drift (measured, the main limitation).** The training data predates current toolchains.
  VS2022 writes `MinorLinkerVersion=38`. That value appears in only 5 of 162,301 training rows, and the model
  pushes it +2.7 to +5.0 log-odds toward malware on every stock Windows 11 binary tested. SysWOW64 `kernel32.dll`
  scores **0.83**: without the review band, that would be a false positive. The policy fails safe, because the
  drift flag sends such files to `MANUAL_REVIEW`. In practice, though, **most modern benign software lands in
  review**. The fix is retraining on recent samples (for example EMBER/SOREL-style corpora); this repo does not
  claim it is production-ready for current software.
- **Adversarial robustness is only partly measured.** [reports/adversarial_eval.md](reports/adversarial_eval.md)
  applies fixed, functionality-preserving edits (overlay, header versions, an extra section, extra imports, extra
  resources) to 17,793 hold-out malware rows in feature space: at most **0.83 %** become `ALLOW` (all edits
  combined), 3.05 % leave `QUARANTINE`, and overlay changes nothing because the features never see it. These are
  non-adaptive edits; an attacker searching many fields, or real binary-level attacks, may do far better.
  There is no adversarial training.
- The grouped split only approximates malware families, so near-variant leakage may still flatter the scores.
- The original binaries are unavailable. The extractor follows the dataset's published feature definitions,
  but it cannot be checked byte-for-byte against the training features.
- Archives are rejected, not unpacked. Packed executables are scored on their packed headers.
- The audit log is tamper-*evident*, not tamper-*proof*: whoever can write the database can rewrite the whole chain
  consistently, which only an externally recorded head (`--expect-head`) exposes. There is no TLS (compose binds
  loopback only), and rate limits are per process and limit request rate, not slot occupancy.
- The CVE-2013-3900 audit would quarantine installers that legitimately store data in certificate padding.
- Authenticode verification does not check revocation (it runs offline), ignores Microsoft's per-root usage
  restrictions, accepts legacy SHA-1/RSA certificate chains (as Windows does), and treats expired certificates
  without a verifiable timestamp as untrusted. A stolen key of an allow-listed signer can still get a
  low-score, drift-flagged file ALLOWed. Catalog-signed files cannot be trusted at all.
- Modern-toolchain recalibration needs a modern training corpus: the training split contains **no** MSVC 14.x
  builds with minor linker version ≥ 38 (see `reports/policy_eval.md`). `scripts/extract_corpus.py` turns folders
  of labeled PE files into a training CSV with the gateway's own extractor; EMBER feature vectors cannot be fed in
  directly (different feature set, no binaries).
- On Windows hosts the parser has only the wall-clock timeout; rlimits apply on Linux and in Docker.
- The Docker image applies Debian security updates at build time, so it is patched but not byte-for-byte reproducible.

## Repository layout

```
src/pegate/          gateway, extractor, scanner, policy, db, static dashboard, ml/ pipeline
tests/               198 tests, including a synthetic PE builder (no binaries in the repo)
scripts/             dataset fetch (SHA-256 verified), audit-log verifier, adversarial eval, corpus
                     extractor, legacy joblib migration, container smoke test
reports/             generated benchmark, policy and Windows sanity reports
Dockerfile · docker-compose.yml · requirements.txt (pinned image deps) · .github/workflows/ci.yml
```

## From v1 to v2

v1 (a student prototype) claimed to be a "live network firewall". In reality it sent IP and port fields to a
model trained on PE headers, which zero-filled every feature. Its dashboard showed hardcoded and random
data, and it blocked IPs through a shell-injectable `netsh`/`iptables` call. v2 drops those claims and does
one thing verifiably: static PE triage at an upload boundary, with measured accuracy, documented failure modes,
and tests for every control.
