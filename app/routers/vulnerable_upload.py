"""
vulnerable_upload.py — INTENTIONALLY INSECURE. Web Security Lab 1 only.
Never deploy this outside the lab's Docker network.

Deliberate mistakes (each is fixed in fixed_upload.py):
  V1  Client filename is trusted to build the storage path: no normalisation,
      no allowlist, no containment check (CWE-22 path traversal). Affects
      both upload (write) and download (read).
  V2  File type is "validated" only from the client-controlled Content-Type
      header. The bytes are never inspected (CWE-434).
  V3  SVG is accepted and served back inline as image/svg+xml, so an SVG with
      <script> runs in the app's origin (stored XSS).
  V4  No size limit and no image dimension limit.

The UploadSentinel score is still computed and logged here, to show that
detection alone does not stop the attack.
"""
import os
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from ..config import settings
from ..db import get_db
from ..models import UploadEvent
from ..risk import score_name

router = APIRouter(prefix="/vulnerable", tags=["vulnerable"])

ALLOWED_CONTENT_TYPES = {"image/png", "image/jpeg", "image/svg+xml", "application/pdf"}
STORAGE_DIR = Path(settings.vulnerable_storage_dir)


def _log(db, request, action, requested, resolved, claimed, size):
    score, reasons = score_name(requested)
    db.add(UploadEvent(
        endpoint="vulnerable", action=action,
        client_ip=request.client.host if request.client else None,
        requested_path=requested, resolved_path=str(resolved),
        content_type_claimed=claimed, bytes=size,
        blocked=False,                      # vulnerable side never blocks
        risk_score=score, reasons="; ".join(reasons) or None,
    ))
    db.commit()


@router.post("/upload")
async def upload(request: Request, file: UploadFile = File(...), db: Session = Depends(get_db)):
    # V2: only the header the client sent is checked.
    if file.content_type not in ALLOWED_CONTENT_TYPES:
        raise HTTPException(400, f"content type {file.content_type} not allowed")

    data = await file.read()                # V4: unbounded read

    dest = STORAGE_DIR / file.filename      # V1: raw client filename
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)

    _log(db, request, "upload", file.filename, dest, file.content_type, len(data))
    return {"stored_as": file.filename, "url": f"/vulnerable/files/{file.filename}"}


@router.get("/files/{filename:path}")
def download(filename: str, request: Request, db: Session = Depends(get_db)):
    target = STORAGE_DIR / filename         # V1: no containment check
    # os.path.isfile (unlike Path.is_file) is False, not an error, on denied paths.
    readable = os.path.isfile(target) and os.access(target, os.R_OK)
    # bytes stays NULL when nothing was served, so the audit can tell them apart.
    _log(db, request, "download", filename, target, None,
         target.stat().st_size if readable else None)

    if not readable:
        raise HTTPException(404, "not found")
    # V3: guessed media type, served inline (SVG executes in our origin).
    return FileResponse(target)
