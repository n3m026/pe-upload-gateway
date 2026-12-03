# Threat model (STRIDE)

Scope: `pe-upload-gateway` v2.0. That covers the FastAPI gateway, the pefile worker pool, the XGBoost/SHAP
scanner, the SQLite scan log, the quarantine store, the analyst dashboard, and the Docker deployment in
`docker-compose.yml`. Every control below names the code that implements it and the test that checks it.
"Residual" is what remains after the control. We accept those risks and document them; we do not hide them.

## System and trust boundaries

```mermaid
flowchart LR
    U["Uploader / client<br/>(untrusted)"] -- "TB1: HTTP, API key" --> G
    A["Analyst browser<br/>(key holder)"] -- "TB1: HTTP, API key" --> G
    subgraph C["Container: uid 10001, read-only rootfs, no capabilities"]
        G["FastAPI gateway"] -- "TB2: pickled bytes over pipe" --> W["pefile worker pool<br/>(RLIMIT_AS / RLIMIT_CPU, wall-clock kill)"]
        G --> S["XGBoost + SHAP + drift check"]
        G --> D[("SQLite<br/>/app/data")]
        G --> Q[("Quarantine<br/>/app/quarantine, 0400")]
    end
    M["models/ (read-only mount)<br/>model.json, scaler.json, manifest, drift_stats"] -- "TB3: SHA-256 verified at startup" --> S
```

| Boundary | What crosses it | Why it matters |
|---|---|---|
| TB1 client to gateway | File bytes, `filename` query, `X-API-Key` | Everything here is attacker-controlled |
| TB2 gateway to parser worker | Raw upload bytes | The parser is the code most exposed to hostile input |
| TB3 disk to model loader | XGBoost JSON booster, JSON scaler and JSON drift statistics (no pickle) | A tampered model or scaler changes verdicts. Drift stats steer the policy |

**Assets:** host integrity (no execution of uploads), gateway availability, correctness of verdicts,
integrity of the model and drift statistics, confidentiality of held samples and of the scan log, and
the API keys.

## STRIDE analysis

### S: Spoofing

| # | Threat | Control (code) | Verified by | Residual risk |
|---|---|---|---|---|
| S1 | An unauthenticated client uploads files or reads telemetry | `X-API-Key` required on `/scan` and `/api/*` (`gateway.require_key`). The gateway refuses to start without keys (`Settings.__post_init__`) | `test_bad_or_missing_key_401`, `test_telemetry_requires_key`, `test_refuses_to_start_without_keys` | Keys are bearer secrets with no expiry or per-user identity. Rotation means editing `.env` and restarting |
| S2 | **API key brute force** | Minimum key length of 24 characters (`MIN_KEY_LENGTH`). Comparison uses fixed-length SHA-256 digests with `secrets.compare_digest` against every key, with no early exit. A per-IP token bucket runs **before** auth, so failed guesses are rate-limited too (`ratelimit.TokenBucket`, 60/min default) | `test_refuses_short_keys`, `test_compare_digest_used`, `test_rate_limit_applies_before_auth` | The limiter keys on the socket IP, so a botnet spreads its guesses across IPs. With 24+ random characters that is still computationally out of reach. State lives in process memory (one replica). Behind a reverse proxy, all clients share one bucket, because `X-Forwarded-For` is deliberately not trusted |
| S3 | Key theft from the dashboard | The key lives in `sessionStorage` only, never in a cookie or `localStorage`, and is never put in a URL. It is cleared on a 401 or on "Forget key". The strict CSP blocks injected scripts that could read it | `test_no_key_material_in_frontend` | Without TLS the key crosses the network in clear text. Compose binds to `127.0.0.1` only; remote use needs a TLS reverse proxy (not shipped) |

### T: Tampering

| # | Threat | Control (code) | Verified by | Residual risk |
|---|---|---|---|---|
| T1 | **Model artifact tampering** (code execution at load, or silently altered verdicts) | **Zero pickle:** the model is XGBoost's native JSON (`model.json`) plus a JSON scaler (`scaler.json`), so loading is data parsing and cannot execute code. The SHA-256 of both files is checked against `manifest.json` **before** parsing, using `hmac.compare_digest` (`ml/artifact.load`). `EXPECTED_MODEL_SHA256` can pin the model hash outside the models folder. File names are fixed in code. `models/` is mounted read-only, and the image does not even contain joblib, shap, scikit-learn or cloudpickle | `test_tampered_model_refused_before_parse`, `test_tampered_scaler_refused`, `test_legacy_pickle_is_never_loaded`, `test_runtime_server_path_never_imports_pickle_libraries` (AST check of 10 runtime modules), `test_pinned_hash_overrides_manifest`, CI smoke checks "no pickle-based model libraries" and "models mount is read-only" | If an attacker can rewrite the model, scaler **and** manifest, a consistent forgery passes; set `EXPECTED_MODEL_SHA256` from a trusted channel. `multiprocessing` still pickles the parser's *results* between our own processes (TB2), so a fully compromised parser worker could attack the parent through that channel |
| T2 | Drift statistics tampered to silence drift flags | The SHA-256 of `drift_stats.json` is pinned in the manifest and verified at startup (`ml/drift.load_stats`). A missing pin is refused | `test_stats_pinned_and_tamper_detected`, `test_missing_pin_refused` | Same as T1: the manifest is the trust anchor |
| T3 | SQL injection through the filename or other fields | All values are bound parameters. Column names come from fixed code keys, never from input (`db.insert`) | Bandit B608 triaged; `test_filename_is_display_only` | None known |
| T4 | Tampering with held samples | Content-addressed name `<sha256>`, opened with `O_EXCL` (never overwritten), mode `0o400`, in a dedicated volume | `test_reupload_of_held_file_is_idempotent`, `test_policy_routing_and_storage`, CI `stat` check: `400 10001` | Root on the host can still change the volume |

### R: Repudiation

| # | Threat | Control (code) | Verified by | Residual risk |
|---|---|---|---|---|
| R1 | "This file was never scanned" or "the verdict was different" | Every decision, including rejections and parser failures, is a row in SQLite with: time, SHA-256, verdict, probability, drift flags, SHAP reasons, model hash, the thresholds in force, and client IP. **Rows form a SHA-256 hash chain** (`prev_hash`, `row_hash` over the stored fields), appended inside `BEGIN IMMEDIATE` so concurrent writers serialize; `prev_hash` is `UNIQUE`, so a fork is impossible even at the storage layer (`db.insert`, `db.verify_chain`). `scripts/verify_audit_log.py` detects modified, deleted, inserted or reordered rows; `--expect-head` detects truncation against a head recorded from `/api/stats` | `test_modified_row_detected`, `test_deleted_row_detected`, `test_inserted_forged_row_detected`, `test_tail_truncation_needs_and_uses_expected_head`, `test_fork_impossible_at_storage_layer`, `test_concurrent_writers_never_fork_the_chain` (8 threads × 40 inserts → 320 contiguous rows, 320 distinct parents), CI smoke "audit log hash chain verifies" | The chain is tamper-*evident*, not tamper-*proof*: someone with write access can rewrite the whole chain consistently. Only an externally stored head (`--expect-head`) catches that. Rows record the client IP, not which API key was used |

### I: Information disclosure

| # | Threat | Control (code) | Verified by | Residual risk |
|---|---|---|---|---|
| I1 | Scan history or sample metadata read without authorization | `/api/*` is keyed. `Cache-Control: no-store` is set on API responses. The dashboard HTML contains no data | `test_telemetry_requires_key`, `test_api_responses_not_cached`, `test_dashboard_page_is_public_and_data_free` | Every key holder sees every scan (no roles) |
| I2 | Error details leak internals | Parser errors map to stable reason codes (`PEParseError.reason`). Unhandled errors return FastAPI's generic 500. Swagger/OpenAPI are disabled. `--no-server-header` hides the server banner | `test_api_docs_disabled` | `/healthz` is public and reveals the model hash on purpose (it lets operators check what is deployed) |
| I3 | Clickjacking or referrer leaks from the dashboard | `X-Frame-Options: DENY`, CSP `frame-ancestors 'none'`, `Referrer-Policy: no-referrer` on every response | `test_security_headers_on_every_response` | None known |

### D: Denial of service

| # | Threat | Control (code) | Verified by | Residual risk |
|---|---|---|---|---|
| D1 | Huge or endless uploads exhaust memory | `Content-Length` is checked first, then streamed bytes are counted and the read stops at 32 MiB (`gateway.read_capped`). A semaphore caps concurrent uploads at 4, which bounds buffered bytes | `test_content_length_over_cap_rejected_before_scan`, `test_streaming_read_stops_pulling_at_cap` (stops at chunk 11 of 10,000), CI 34 MB upload → 413 | 4 × 32 MiB in memory is the design ceiling. Slow-loris style connections are left to uvicorn and the proxy |
| D2 | **Parser DoS from corrupt or crafted PEs** (directory loops, huge section/resource/import counts, pathological structures) | The `MZ` + `PE\0\0` check runs before pefile. Caps: 96 sections (Windows loader limit), 4,096 resources, 20,000 imports, 16 certificate entries. pefile errors become `malformed`. Parsing runs in a separate worker process with a **5 s wall-clock kill**, `RLIMIT_AS` = 1 GiB and `RLIMIT_CPU` = 500 s per worker lifetime (`extractor.extract_isolated`, `_init_worker`). Workers are recycled after 50 tasks (≤ 250 s worst-case CPU, half the limit), so a healthy worker is retired before `SIGXCPU` could kill it mid-scan. Anything that claims to be a PE but can't be parsed goes to **QUARANTINE** (fails closed, `policy.FAIL_CLOSED_REASONS`) | 300 random mutations and every truncation offset (`test_random_mutations_fail_closed`, `test_every_truncation_fails_closed`), `test_isolated_kills_on_timeout`, `test_isolated_survives_worker_crash`, `test_memory_bomb_contained_by_rlimit_as` (Linux), `test_worker_runs_under_memory_and_cpu_rlimits` (Linux), CI `/proc/<worker>/limits` check | A timeout restarts the whole pool, so a scan running at the same moment in the other worker also fails as `timeout`. On Windows hosts only the wall-clock kill applies (no rlimits). An attacker who can keep producing 5-second parses can tie up both workers |
| D3 | **Zip/decompression bombs** | The gateway accepts only PE files. Archives fail the `MZ`/`PE` check and are rejected (`not_pe`, HTTP 415) before any parsing. Nothing is decompressed: pefile reads resources as raw bytes, and packed sections (UPX etc.) are scored as stored, not unpacked | `test_non_pe_rejected` (PDF/ELF/garbage), dashboard test for `not_pe` | Archive-delivered malware is **out of scope**. Another stage must unpack and resubmit inner files |
| D4 | Request floods | **Two token buckets** (60/min each, burst 60): per client IP **before** auth, and per SHA-256(API key) **after** auth, so one key spread over many IPs gets one budget. Both return 429 with `Retry-After`. Bucket tables are pruned above 10,000 entries | `test_rate_limit_429_with_retry_after`, `test_rate_limit_applies_before_auth`, `test_per_key_bucket_limits_a_key_regardless_of_ip`, `test_rejected_keys_do_not_drain_a_valid_keys_bucket`, `test_key_table_bounded` | Single-replica, in-memory. A token bucket limits request *rate*, not slot *occupancy*: a key within its budget can still hold all 4 scan slots with slow uploads. A per-key in-flight cap would close that. Volumetric DDoS belongs upstream |

### E: Elevation of privilege

| # | Threat | Control (code) | Verified by | Residual risk |
|---|---|---|---|---|
| T5 | **CVE-2013-3900 signature padding**: data smuggled inside the Authenticode `WIN_CERTIFICATE` after the PKCS#7 blob, which Windows does not hash, so a tampered file still shows as validly signed | `extractor.check_cert_padding` walks every 8-byte-aligned entry of `DATA_DIRECTORY[4]`; for `WIN_CERT_TYPE_PKCS_SIGNED_DATA` the DER `SEQUENCE` length must account for the entry, leaving at most 7 zero alignment bytes (Microsoft's `EnableCertPaddingCheck` semantics). Violations raise `cert_padding_cve_2013_3900`, a fail-closed reason → `QUARANTINE` | `test_cve_2013_3900_padding_rejected` (×3), `test_cve_2013_3900_non_zero_alignment_bytes_rejected`, `test_multiple_certificates_each_checked`, `test_signed_pe_with_clean_certificate_table_parses` (×4); measured **0 false positives on 1,267** real embedded-signature binaries from System32 and Program Files | It checks the *structure*, not the signature itself (no chain or hash validation). Some legitimate installers deliberately store data in certificate padding (the reason Microsoft left the check opt-in); those would be quarantined |
| T6 | **Signed-but-modified binaries, and trust abuse through signatures** (patching a signed vendor file; or a valid signature used to look legitimate) | `authenticode.inspect` runs in the isolated worker and verifies: the file's Authenticode digest, the signed messageDigest, the signer's signature, and a chain to Microsoft's root program (`mscerts`) or `PEGATE_EXTRA_TRUSTED_ROOTS`, with codeSigning EKU and validity at a *verified* RFC 3161 / countersignature time (else now). Any integrity failure is `tampered` → **QUARANTINE whatever the score**. A *valid* signature from a configured signer (`PEGATE_TRUSTED_SIGNERS`, default `Microsoft Corporation`) only lifts the drift-only review case; it never lowers a score-based review or any QUARANTINE | `tests/test_authenticode.py` (real ECDSA signatures from an in-test PKI: valid, untrusted root, 3 tampered offsets, forged signature, wrong EKU, expired, garbage, 150 mutations, isolated worker), `test_signature_routing` (×6), the policy property tests (`test_tampered_signature_always_quarantines`, `test_trusted_signer_only_lifts_the_drift_only_case`), Windows tests on real `bcdedit.exe` (valid; 1-byte patch → tampered), CI smoke: test-CA signature `untrusted` in-container and the patched copy QUARANTINEd. Cross-checked against `signify` on **3,710** real signed PEs: same verdict on 3,706; the 4 differences are stricter (3 expired without a verifiable timestamp, 1 MD5 digest) | No revocation checking (offline). Microsoft's per-root usage restrictions (CTL) are not applied, so any root in the bundle can anchor a code-signing chain. Legacy SHA-1/RSA certificate signatures are accepted, as Windows does. Stolen or misused signing keys of an allow-listed signer can still get a *low-score, drifted* file ALLOWed. Catalog-signed OS files carry no embedded signature and gain nothing |
| E1 | **Quarantine execution risk**: a held malware sample gets executed | Uploads are never written as executables and never run. Bytes stay in memory for analysis. Held files get a content-hash name with no extension, mode `0o400` (no execute bit, read-only even for the owner), and live in a dedicated named volume. The parser is pure Python (`pefile`) reading bytes; nothing is mapped or loaded as code | CI smoke check: `stat` → `400 10001`. `test_policy_routing_and_storage` checks `0o400` on POSIX and the read-only attribute on Windows | An analyst who copies a sample out of the volume can still run it by hand. Handling procedures are outside the software. The volume is not mounted `noexec` (Docker named volumes don't support it); `0o400` and the missing extension are the controls |
| E2 | Container breakout or privilege gain after a parser compromise | Non-root uid 10001, `cap_drop: [ALL]`, `no-new-privileges`, read-only root filesystem with `/tmp` as tmpfs, `pids_limit` 256, `mem_limit` 3g, no pip in the image, base image pinned by digest, Trivy image scan in CI | CI smoke checks: `id -u` = 10001, `CapEff` = 0, `NoNewPrivs` = 1, writes to `/app` and `/app/models` fail | Kernel-level escapes are not addressed (no seccomp or AppArmor profile beyond Docker's defaults) |
| E3 | **Stored XSS** through filenames or other recorded fields, reaching the analyst session (which holds the key) | Filenames are display-only: control characters stripped, capped at 255 characters, never used as a path. The dashboard renders every untrusted field via `textContent`/`title` only. CSP is `default-src 'none'; script-src 'self'; style-src 'self'` with no `unsafe-inline` or `unsafe-eval`, so even an injected `<script>` would not run | `test_frontend_uses_no_html_sinks` (no `innerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, `srcdoc`), `test_hostile_filename_returned_as_inert_json`, a headless-browser check (an `<img src=x onerror=alert(1)>` filename rendered as text, 0 `<img>` elements in the DOM) | The browser check is manual; CI has static checks only |

### ML-specific: evasion and drift (cuts across T and E)

| # | Threat | Control (code) | Verified by | Residual risk |
|---|---|---|---|---|
| M1 | **Temporal-drift evasion**: build malware with a modern toolchain (VS2022 writes `MinorLinkerVersion=38`, which appears in only 5 of 162,301 training rows) so the model sees unfamiliar features | Drift flags (training-split range plus rare discrete values, `ml/drift.flags`) can only **raise** a verdict: low-score + drift → `MANUAL_REVIEW`; high-score + drift → still `QUARANTINE`, never downgraded (`policy.Policy.decide`) | `test_drift_only_ever_raises_severity` (all 1,001 scores from 0.000 to 1.000), `test_decision_table` | **Measured cost:** every stock Windows 11 binary tested is drift-flagged, so modern benign uploads mostly land in review (see `reports/windows_sanity.md`). The model needs retraining on recent samples |
| M2 | Adversarial feature manipulation (overlay, header versions, extra sections, imports or resources to look benign) | The policy's review band only; no adversarial training. **Measured** with `scripts/eval_adversarial.py` on 17,793 hold-out malware rows (feature-space simulation of functionality-preserving edits): newly ALLOWed 0.00 % (overlay), 0.15 % (header versions), 0.04 % (extra section), 0.01 % (extra imports), 0.56 % (resources), **0.83 % (all combined)**; 3.05 % left QUARANTINE | `reports/adversarial_eval.md`, `tests/test_adversarial.py` (edit arithmetic) | Partly open. These are fixed, non-adaptive edits toward one benign profile; an adaptive attacker searching many fields, or real problem-space attacks on actual binaries, may do much better. The 54 features are blind to overlay content entirely |
| M3 | Label noise and duplicates inflating the reported accuracy, which overstates protection | Exact-duplicate removal (24.94% of rows), conflicting-label rows dropped, grouped split on a structural signature, model selection on CV only (`ml/dataset`, `ml/train`) | `reports/benchmark.md` protocol comparison | The grouping only approximates malware families, so near-variant leakage may remain |

## Out of scope

Dynamic analysis or sandboxing, archive unpacking, TLS termination, multi-tenant RBAC, tamper-evident
audit logging, and adversarially robust ML. Each is a named gap above, not an implied capability.
