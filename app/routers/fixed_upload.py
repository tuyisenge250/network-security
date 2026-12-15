"""
fixed_upload.py — hardened version of vulnerable_upload.py.

  F1 (fixes V1)  The client filename never touches the filesystem. Files are
                 stored as <uuid4>.<ext>, looked up by UUID through Postgres,
                 and the resolved path is checked to be inside the storage
                 root before every read.
  F2 (fixes V2)  The type comes from the file's magic bytes, not the header.
                 Images are fully decoded and re-encoded with Pillow, which
                 drops EXIF/XMP metadata and any appended (polyglot) payload.
  F3 (fixes V3)  SVG/HTML are rejected. Responses are sent as attachments
                 with nosniff and a sandboxing CSP.
  F4 (fixes V4)  Size cap, pixel-count cap (decompression bombs) and a
                 maximum side length.
"""
import hashlib
import io
import uuid
from pathlib import Path

import filetype
from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse
from PIL import Image
from sqlalchemy.orm import Session

from ..config import settings
from ..db import get_db
from ..models import FixedUpload, UploadEvent
from ..risk import score_name, score_type_mismatch

router = APIRouter(prefix="/fixed", tags=["fixed"])

STORAGE_DIR = Path(settings.fixed_storage_dir).resolve()
ALLOWED = {  # detected extension -> canonical MIME
    "png": "image/png",
    "jpg": "image/jpeg",
    "pdf": "application/pdf",
}
Image.MAX_IMAGE_PIXELS = settings.max_image_pixels

SAFE_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; sandbox",
    "Cache-Control": "private, no-store",
}


def _log(db, request, action, requested, resolved, claimed, detected, size, blocked, extra=()):
    score, reasons = score_name(requested)
    s2, r2 = score_type_mismatch(claimed, detected) if action == "upload" else (0, [])
    reasons = reasons + r2 + list(extra)
    db.add(UploadEvent(
        endpoint="fixed", action=action,
        client_ip=request.client.host if request.client else None,
        requested_path=requested, resolved_path=str(resolved) if resolved else None,
        content_type_claimed=claimed, content_type_detected=detected,
        bytes=size, blocked=blocked, risk_score=min(score + s2, 100),
        reasons="; ".join(reasons) or None,
    ))
    db.commit()


def _reencode(raw: bytes, ext: str) -> bytes:
    try:
        img = Image.open(io.BytesIO(raw))
        img.load()
    except Exception:
        raise HTTPException(400, "not a valid image")
    if max(img.size) > settings.max_image_side:
        raise HTTPException(400, "image dimensions too large")
    out = io.BytesIO()
    if ext == "jpg":
        img.convert("RGB").save(out, format="JPEG", quality=90)
    else:
        img.convert("RGBA").save(out, format="PNG")
    return out.getvalue()


@router.post("/upload")
async def upload(request: Request, file: UploadFile = File(...), db: Session = Depends(get_db)):
    raw = await file.read(settings.max_upload_bytes + 1)
    if len(raw) > settings.max_upload_bytes:
        _log(db, request, "upload", file.filename, None, file.content_type, None,
             len(raw), True, ["over size limit"])
        raise HTTPException(413, "file too large")

    kind = filetype.guess(raw)
    ext = kind.extension if kind else None
    detected = ALLOWED.get(ext)
    if detected is None:
        _log(db, request, "upload", file.filename, None, file.content_type,
             kind.mime if kind else "unknown", len(raw), True, ["type not allowed by content"])
        raise HTTPException(400, "file type not allowed (checked by content, not by name)")

    if ext in ("png", "jpg"):
        try:
            raw = _reencode(raw, ext)
        except HTTPException as e:
            _log(db, request, "upload", file.filename, None, file.content_type,
                 detected, len(raw), True, [e.detail])
            raise

    file_id = uuid.uuid4()
    stored_name = f"{file_id.hex}.{ext}"
    dest = STORAGE_DIR / stored_name
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(raw)

    db.add(FixedUpload(
        id=file_id, original_filename=(file.filename or "")[:255], stored_name=stored_name,
        content_type=detected, sha256=hashlib.sha256(raw).hexdigest(), size=len(raw),
    ))
    _log(db, request, "upload", file.filename, dest, file.content_type, detected, len(raw), False)
    return {"id": str(file_id), "content_type": detected, "size": len(raw),
            "url": f"/fixed/files/{file_id}"}


@router.get("/files/{file_id:path}")  # :path only so rejected attempts get logged
def download(file_id: str, request: Request, db: Session = Depends(get_db)):
    try:
        fid = uuid.UUID(file_id)
    except ValueError:
        _log(db, request, "download", file_id, None, None, None, None, True, ["not a UUID"])
        raise HTTPException(404, "not found")

    record = db.get(FixedUpload, fid)
    if record is None:
        _log(db, request, "download", file_id, None, None, None, None, True, ["unknown id"])
        raise HTTPException(404, "not found")

    path = (STORAGE_DIR / record.stored_name).resolve()
    if not path.is_relative_to(STORAGE_DIR) or not path.is_file():
        _log(db, request, "download", file_id, path, None, None, None, True, ["escapes storage root"])
        raise HTTPException(404, "not found")

    _log(db, request, "download", file_id, path, None, record.content_type, record.size, False)
    safe_name = f"{fid.hex}.{record.stored_name.rsplit('.', 1)[-1]}"
    return FileResponse(path, media_type=record.content_type, filename=safe_name,
                        content_disposition_type="attachment", headers=SAFE_HEADERS)
