# Remediation Report: Web Security Lab 1 (File Upload)

**Student:** `<STUDENT_ID>`  **Date:** `<date>`  **App:** FastAPI + PostgreSQL (Docker)

## 1. Summary

The upload service (`vulnerable_upload.py`) used the client-supplied filename to build
filesystem paths. An unauthenticated attacker could read any file the app process
could reach, including the instance flag at `/data/secret.flag`. Three more weaknesses made
things worse: file types were trusted from the client's Content-Type header, SVG was served inline, and
there were no size limits. The fixed version (`fixed_upload.py`) never derives a path from user
input. It identifies files by their bytes, re-encodes images, and returns downloads as
non-executable attachments. Automated checks confirm the exploit no longer works and
normal uploads still do.

**Severity:** High (CWE-22 path traversal + CWE-434 unrestricted upload). No authentication is needed.

## 2. Exploit steps and evidence

1. `docker compose exec app python scripts/seed_flag.py` → `FLAG-<id>-<random>` written to `/data/secret.flag`.
2. Send `GET /vulnerable/files/..%2F..%2F..%2Fdata%2Fsecret.flag`. The `%2F` encoding stops the client
   from collapsing `../`. The server decodes it and builds `/app/storage/vulnerable/../../../data/secret.flag`, which resolves to `/data/secret.flag`.
3. Response: `HTTP 200 text/plain`, body = the flag.

```
>>> GET http://localhost:8000/vulnerable/files/..%2F..%2F..%2Fdata%2Fsecret.flag
<<< HTTP 200  content-type: text/plain; charset=utf-8
FLAG CAPTURED: FLAG-demo01-2a63711ec406444d
RESULT: PASS: vulnerable endpoint leaks the seeded flag
```
*(Screenshot: `evidence/<screenshot>.png`; logs: `evidence/verify_exploit_*.log`)*

UploadSentinel audit entry for the same request: `vulnerable download risk=75 served
"parent-directory traversal (..); targets sensitive location"`. The attack was **detected
but not stopped**, which shows that logging alone is not a fix.

## 3. Root cause

| # | Mistake (vulnerable_upload.py) | Consequence |
|---|---|---|
| V1 | `STORAGE_DIR / file.filename` and `STORAGE_DIR / filename` with no normalisation or containment check | Arbitrary file read (download) and arbitrary write/overwrite (upload) |
| V2 | Type check = `file.content_type in ALLOWED` (a header the client controls) | Any bytes can be stored as "image/png" |
| V3 | SVG allowed, served inline with its guessed MIME type | Stored XSS in the app's origin |
| V4 | `await file.read()` with no cap, no pixel limit | Memory/disk exhaustion, decompression bombs |

The underlying design flaw: **user input was used as a filesystem identifier.**

## 4. Fixes and why they work

| Fix | Change in fixed_upload.py | Why it works |
|---|---|---|
| F1 | Store as `<uuid4>.<ext>`. Download by UUID through the `fixed_uploads` table. Check `resolve().is_relative_to(STORAGE_DIR)` before every read | The attacker never controls any part of a path. The containment check is a second layer of defence in case that ever breaks |
| F2 | `filetype.guess()` on the bytes; allowlist png/jpg/pdf; images decoded and **re-encoded** with Pillow | The type comes from the file's content, not its label. Re-encoding drops EXIF/GPS, appended polyglot payloads and malformed chunks |
| F3 | SVG/HTML rejected. Responses use `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `CSP: default-src 'none'; sandbox` | Even if a file slipped through, the browser will not render or run it |
| F4 | 5 MiB cap (`read(max+1)`), `Image.MAX_IMAGE_PIXELS`, max side 4096 | Bounds memory and CPU per request |

**Verification** (`scripts/verify_fix.sh`, all PASS): traversal → 404 with no flag; HTML disguised as PNG → 400;
SVG → 400; real PNG upload → 200 and download → 200 with valid PNG magic bytes; attachment and nosniff
headers present.

## 5. Hardening recommendations

1. **Headers:** set `nosniff`, a strict CSP and `Content-Disposition: attachment` on all user content.
   Better still, serve uploads from a **separate cookieless domain** (e.g. `usercontent.example`) so that stored XSS
   cannot reach session cookies.
2. **Storage policy:** keep uploads outside the web root and the app directory, use random names, and keep
   metadata in the DB. The container already runs as a non-root user; add a read-only root filesystem, and keep secrets
   unreadable by that user. Object storage (S3/MinIO) with pre-signed URLs removes path handling entirely.
3. **Image re-encoding:** always decode and re-encode images. Enforce pixel and size limits. Do it in a
   worker with memory/CPU limits. For PDFs, add sanitisation (e.g. `qpdf`) and antivirus scanning (ClamAV).
4. **Logging and detection:** keep the UploadSentinel audit trail. Alert when risk ≥ 50 and on any read of a
   sensitive path, and rate-limit or block IPs that send repeated high-risk requests. Detection must sit alongside
   prevention: the vulnerable endpoint logged the attack and still leaked the flag.
5. **Auth and rate limits:** require authentication for uploads, enforce per-user quotas, and make
   downloads check ownership (prevents IDOR between users).
