#!/usr/bin/env bash
# Verify the hardening claims against a running `docker compose up` stack (Linux).
# Needs: PEGATE_API_KEYS in the environment, the stack healthy on 127.0.0.1:8000,
# and the repo's tests/ folder (for the synthetic PE builder). Exits non-zero on any failure.
set -euo pipefail
BASE=http://127.0.0.1:8000
KEY="${PEGATE_API_KEYS%%,*}"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

exec_in() { docker compose exec -T gateway "$@"; }
fail() { echo "FAIL $*"; exit 1; }
expect_eq() {  # actual expected description
  if [ "$1" = "$2" ]; then echo "PASS $3"; else fail "$3 (got '$1', want '$2')"; fi
}
expect_ok() {  # description command...
  local desc=$1; shift
  if "$@"; then echo "PASS $desc"; else fail "$desc"; fi
}
expect_fail() {  # description command...  (the command must NOT succeed)
  local desc=$1; shift
  if "$@"; then fail "$desc"; else echo "PASS $desc"; fi
}
status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }

python -c "import sys; sys.path.insert(0, 'tests'); from pe_builder import build_pe; \
open('$TMP/ok.exe','wb').write(build_pe(with_imports=True)); \
open('$TMP/bad.exe','wb').write(build_pe(number_of_sections=0xFFFF))"
# Authenticode: signed by a throwaway CA the container does not trust; then the same file patched by 1 byte.
python -c "import sys; sys.path.insert(0, 'tests'); import authenticode_builder as b; \
k, ca = b.make_ca(); lk, leaf = b.make_leaf(k, ca); pe = bytearray(b.sign_pe(lk, leaf, [ca])); \
open('$TMP/signed.exe','wb').write(pe); pe[0x207] ^= 1; open('$TMP/patched.exe','wb').write(pe)"
head -c 34000000 /dev/zero > "$TMP/big.bin"

expect_eq "$(status "$BASE/healthz")" 200 "healthz"
expect_eq "$(status "$BASE/api/stats")" 401 "telemetry requires API key"
expect_eq "$(status -X POST "$BASE/scan" -H "X-API-Key: $KEY" --data-binary @"$TMP/big.bin")" 413 "32 MiB upload cap"
expect_ok "CSP header on dashboard" sh -c "curl -sI '$BASE/' | grep -qi \"^content-security-policy: default-src 'none'\""

verdict=$(curl -fsS -X POST "$BASE/scan?filename=ok.exe" -H "X-API-Key: $KEY" --data-binary @"$TMP/ok.exe" \
  | python -c "import sys, json; print(json.load(sys.stdin)['verdict'])")
expect_ok "real scan through worker pool ($verdict)" sh -c "echo '$verdict' | grep -Eq '^(ALLOW|MANUAL_REVIEW|QUARANTINE)$'"

verdict=$(curl -fsS -X POST "$BASE/scan?filename=bad.exe" -H "X-API-Key: $KEY" --data-binary @"$TMP/bad.exe" \
  | python -c "import sys, json; print(json.load(sys.stdin)['verdict'])")
expect_eq "$verdict" QUARANTINE "corrupt PE fails closed"

status=$(curl -fsS -X POST "$BASE/scan?filename=signed.exe" -H "X-API-Key: $KEY" --data-binary @"$TMP/signed.exe" \
  | python -c "import sys, json; print(json.load(sys.stdin)['signature']['status'])")
expect_eq "$status" untrusted "Authenticode verified in-container (intact, untrusted test root)"
verdict=$(curl -fsS -X POST "$BASE/scan?filename=patched.exe" -H "X-API-Key: $KEY" --data-binary @"$TMP/patched.exe" \
  | python -c "import sys, json; d = json.load(sys.stdin); print(d['verdict'], d['signature']['status'])")
expect_eq "$verdict" "QUARANTINE tampered" "signed file patched after signing is quarantined"
sha=$(sha256sum "$TMP/bad.exe" | cut -d' ' -f1)
expect_eq "$(exec_in stat -c '%a %u' "/app/quarantine/$sha")" "400 10001" "quarantined file mode 0400, owner uid 10001"

expect_ok "no pickle-based model libraries in the image (joblib, shap, sklearn, cloudpickle)" \
  exec_in python -c "import importlib.util as u, sys; sys.exit(any(u.find_spec(m) for m in ('joblib', 'shap', 'sklearn', 'cloudpickle')))"
expect_ok "audit log hash chain verifies (4 scans recorded)" \
  exec_in python -c "import sys; from pegate import db; r = db.verify_chain('/app/data/scans.sqlite3'); print(r['rows'], r['head']); sys.exit(not (r['ok'] and r['rows'] >= 4))"

expect_eq "$(exec_in id -u)" 10001 "runs as non-root uid 10001"
expect_fail "root filesystem is read-only" exec_in sh -c 'touch /app/probe 2>/dev/null'
expect_fail "models mount is read-only" exec_in sh -c 'touch /app/models/probe 2>/dev/null'
expect_eq "$(exec_in awk '/^CapEff/ {print $2}' /proc/self/status)" 0000000000000000 "no effective capabilities"
expect_eq "$(exec_in awk '/^NoNewPrivs/ {print $2}' /proc/self/status)" 1 "no-new-privileges"

# POSIX rlimits on the parser workers (spawned multiprocessing children of uvicorn)
limits=$(exec_in sh -c 'for p in /proc/[0-9]*; do tr "\0" " " < $p/cmdline 2>/dev/null | grep -q multiprocessing.spawn && grep -E "Max (address space|cpu time)" $p/limits; done' || true)
echo "$limits"
expect_ok "worker RLIMIT_AS = 1 GiB" sh -c "echo '$limits' | grep -Eq 'Max address space +1073741824 +1073741824'"
expect_ok "worker RLIMIT_CPU = 500 s lifetime" sh -c "echo '$limits' | grep -Eq 'Max cpu time +500 +505'"
echo "ALL CONTAINER CHECKS PASSED"
