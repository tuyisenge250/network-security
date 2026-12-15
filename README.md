# Web Security Lab 1: Vulnerable File Upload → Exploit → Fix

> ⚠️ `app/routers/vulnerable_upload.py` is **intentionally insecure**. The app is bound
> to `127.0.0.1` only. Do not expose it to a network.

## 1. Stack

| Part | Choice | Why |
|---|---|---|
| Web | Python 3.12 + **FastAPI** | Small code, auto-generated `/docs` UI for manual testing |
| DB | **PostgreSQL 16** | Stores the flag (hashed lookup), upload metadata and the audit log |
| Runtime | **Docker Compose** | Same paths on every machine, so the exploit is reproducible |
| Image handling | Pillow + `filetype` | Magic-byte detection and re-encoding in the fixed version |

**What's different (UploadSentinel):** both endpoints score every request with the same
risk heuristics (`app/risk.py`) and log it to Postgres. The `/admin` dashboard shows the
same attack side by side: **detected but served** on the vulnerable endpoint, **detected and
blocked** on the fixed one. It also checks the flag's integrity using its SHA-256 hash and
counts how many times the vulnerable endpoint served the flag file, without ever exposing
the flag itself over HTTP.

## 2. Scenario and threat model

*"DocuDrop"* lets users upload an **avatar** (PNG/JPEG) or an **invoice** (PDF) and view
it later at a link. **Attacker:** any anonymous internet user who can send HTTP requests
(no account needed, since upload and download are unauthenticated). **What they can do:**
choose any filename, `Content-Type` header and file body, and request any download path.
**Goal:** read server-side secrets, specifically the instance flag at `/data/secret.flag`, which
sits outside the upload directory. A secondary goal is storing active content (SVG/HTML) that
runs in other users' browsers. **Assets:** the flag file, the `secrets` table, and
other users' uploads. **Out of scope:** DoS against Postgres and container escape.

## 3. Layout

```
app/
  main.py                      FastAPI app, routers, DB init
  routers/vulnerable_upload.py INTENTIONALLY VULNERABLE (V1–V4)
  routers/fixed_upload.py      hardened version (F1–F4)
  routers/admin.py             UploadSentinel audit + flag integrity
  risk.py                      heuristic risk scorer
  static/admin.html            dashboard page
scripts/seed_flag.py           creates FLAG-<student_id>-<random>
scripts/verify_exploit.sh      PASS = exploit works on vulnerable
scripts/verify_fix.sh          PASS = exploit blocked + upload still works
exploits/exploit_path_traversal.py   PoC (stdlib only)
REMEDIATION_REPORT.md
```

## 4. Run it

Requirements: Docker with Compose v2, `curl`, `python3` (stdlib only on the host).

```bash
cp .env.example .env              # set STUDENT_ID=<your id> and ADMIN_API_KEY
docker compose up -d --build      # app on http://127.0.0.1:8000, Postgres internal only
docker compose exec app python scripts/seed_flag.py   # prints the flag; rerun to rotate it
```

**Ports:** app `127.0.0.1:8000`. Postgres `5432` is only reachable inside the compose network.
**Student id:** comes from `STUDENT_ID` in `.env` and appears in the flag as `FLAG-<STUDENT_ID>-<16 hex>`.

## 5. Exploit and verify

```bash
python3 exploits/exploit_path_traversal.py          # prints FLAG CAPTURED: ...
./scripts/verify_exploit.sh                          # exit 0 = vulnerable leaks the flag
./scripts/verify_fix.sh                              # exit 0 = fixed blocks it, PNG upload still works
```

On Windows, run these in Git Bash or WSL; if `python3` is not found, use `python`. The verify scripts
pick the right one themselves.

Raw curl equivalent:
```bash
curl -s "http://127.0.0.1:8000/vulnerable/files/..%2F..%2F..%2Fdata%2Fsecret.flag"   # flag
curl -s "http://127.0.0.1:8000/fixed/files/..%2F..%2F..%2Fdata%2Fsecret.flag"        # 404
```

Both verify scripts save a timestamped log to `evidence/`. For the screenshot deliverable,
run `verify_exploit.sh` in a terminal and capture it. Then open
`http://127.0.0.1:8000/admin` (enter your `ADMIN_API_KEY`) and capture the dashboard too.

Server logs: `docker compose logs app`.
Reset everything: `docker compose down -v`.

**Upgrading from an older build:** the app now runs as a non-root user, but existing volumes are
owned by root. Run `docker compose down -v` once (this deletes uploads, audit log and flag), then
repeat the steps in section 4.
