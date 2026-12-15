#!/usr/bin/env bash
# verify_fix.sh — PASS only if, against the fixed endpoint:
#   1. the same traversal exploit gets no flag
#   2. a spoofed upload (HTML claiming image/png) is rejected
#   3. an SVG upload is rejected
#   4. a real PNG still uploads and downloads (functionality kept)
#   5. the download carries attachment + nosniff headers
set -uo pipefail
cd "$(dirname "$0")/.."

# On Windows, python3 can be a Microsoft Store stub, so test that it really runs.
PY=""
for c in python3 python; do "$c" -c 'import sys; sys.exit(sys.version_info < (3,))' >/dev/null 2>&1 && { PY="$c"; break; }; done
[[ -n "$PY" ]] || { echo "Python 3 not found on PATH"; exit 2; }

BASE_URL="${BASE_URL:-http://localhost:8000}"
LOG="evidence/verify_fix_$(date +%Y%m%d_%H%M%S).log"
TMP="$(mktemp -d)"
# Git Bash: curl and python need a Windows-style path, not /tmp/...
command -v cygpath >/dev/null 2>&1 && TMP="$(cygpath -m "$TMP")"
trap 'rm -rf "$TMP"' EXIT
mkdir -p evidence

fails=0
check() { if [[ "$2" == "$3" ]]; then echo "  ok   $1 (got $2)"; else echo "  FAIL $1 (expected $3, got $2)"; fails=$((fails+1)); fi; }

{
  echo "== verify_fix  $(date -Is)  target=$BASE_URL/fixed"

  echo "[1] traversal exploit against /fixed"
  "$PY" exploits/exploit_path_traversal.py --base-url "$BASE_URL" --target fixed >"$TMP/x.log" 2>&1
  sed 's/^/     /' "$TMP/x.log"
  if grep -q "FLAG CAPTURED" "$TMP/x.log"; then check "no flag leaked" "leaked" "blocked"; else check "no flag leaked" "blocked" "blocked"; fi

  echo "[2] spoofed upload: HTML body, claimed image/png"
  printf '<html><script>alert(1)</script></html>' > "$TMP/evil.png"
  code=$(curl -s -o /dev/null -w '%{http_code}' -F "file=@$TMP/evil.png;type=image/png" "$BASE_URL/fixed/upload")
  check "spoofed type rejected" "$code" "400"

  echo "[3] SVG upload"
  printf '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>' > "$TMP/x.svg"
  code=$(curl -s -o /dev/null -w '%{http_code}' -F "file=@$TMP/x.svg;type=image/svg+xml" "$BASE_URL/fixed/upload")
  check "svg rejected" "$code" "400"

  echo "[4] legitimate PNG round-trip"
  "$PY" - "$TMP/ok.png" <<'PY'
import struct, sys, zlib
w = h = 8
raw = b"".join(b"\x00" + b"\xcc\x22\x22" * w for _ in range(h))
chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
open(sys.argv[1], "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
                              + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))
PY
  resp=$(curl -s -F "file=@$TMP/ok.png;type=image/png" "$BASE_URL/fixed/upload")
  echo "     upload response: $resp"
  id=$("$PY" -c 'import json,sys; print(json.loads(sys.argv[1]).get("id",""))' "$resp" 2>/dev/null)
  [[ -n "$id" ]] && check "upload accepted" "yes" "yes" || check "upload accepted" "no" "yes"
  code=$(curl -s -D "$TMP/h" -o "$TMP/dl.png" -w '%{http_code}' "$BASE_URL/fixed/files/$id")
  check "download works" "$code" "200"
  check "downloaded file is PNG" "$(head -c 8 "$TMP/dl.png" | od -An -tx1 | tr -d ' \n')" "89504e470d0a1a0a"

  echo "[5] response headers"
  grep -qi '^content-disposition: attachment' "$TMP/h" && check "attachment" yes yes || check "attachment" no yes
  grep -qi '^x-content-type-options: nosniff' "$TMP/h" && check "nosniff" yes yes || check "nosniff" no yes

  if [[ $fails -eq 0 ]]; then echo "RESULT: PASS: exploit blocked, functionality intact"; exit 0; fi
  echo "RESULT: FAIL: $fails check(s) failed"; exit 1
} 2>&1 | tee "$LOG"
rc=${PIPESTATUS[0]}
echo "evidence saved to $LOG"
exit "$rc"
