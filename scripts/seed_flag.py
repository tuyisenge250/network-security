#!/usr/bin/env python3
"""
seed_flag.py — create this instance's unique flag.

Format: FLAG-{STUDENT_ID}-{16 random hex chars}
Written to:
  1. SECRET_FLAG_PATH (default /data/secret.flag), outside the upload root.
     Only the vulnerable endpoint's traversal bug can reach it.
  2. Postgres table `secrets`, used by /admin/flag-integrity. The plaintext
     is never returned over HTTP, only its SHA-256.

Run:  docker compose exec app python scripts/seed_flag.py
Each run rotates the flag.
"""
import hashlib
import os
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import settings  # noqa: E402
from app.db import Base, SessionLocal, engine, wait_for_db  # noqa: E402
from app.models import Secret  # noqa: E402


def main() -> None:
    student_id = settings.student_id
    if student_id == "changeme":
        print("[seed] WARNING: STUDENT_ID is not set; using 'changeme'. Set it in .env.")

    flag = f"FLAG-{student_id}-{secrets.token_hex(8)}"
    digest = hashlib.sha256(flag.encode()).hexdigest()

    path = Path(settings.secret_flag_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(flag + "\n")
    os.chmod(path, 0o640)

    wait_for_db()
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        row = db.query(Secret).filter_by(label="primary").first()
        if row:
            row.flag, row.flag_sha256 = flag, digest
        else:
            db.add(Secret(label="primary", flag=flag, flag_sha256=digest))
        db.commit()

    print(f"[seed] flag file : {path}")
    print(f"[seed] flag      : {flag}")
    print(f"[seed] sha256    : {digest}")


if __name__ == "__main__":
    main()
