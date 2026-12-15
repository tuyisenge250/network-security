"""
admin.py — UploadSentinel dashboard (the lab's innovation piece).

GET /admin/audit           JSON: every event, risk score, blocked or not,
                           and a side-by-side vulnerable vs fixed summary.
GET /admin/flag-integrity  SHA-256 of the seeded flag (never the plaintext),
                           plus whether the flag file was ever served.
GET /admin                 Small HTML page that renders /admin/audit.

All routes need the X-Admin-Key header (the HTML page asks for it).
"""
import hashlib
import hmac
from pathlib import Path

from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.responses import HTMLResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import settings
from ..db import get_db
from ..models import Secret, UploadEvent

router = APIRouter(prefix="/admin", tags=["admin"])


def require_admin(x_admin_key: str = Header(default="")):
    if not hmac.compare_digest(x_admin_key, settings.admin_api_key):
        raise HTTPException(401, "missing or invalid X-Admin-Key")


def _outcome(e: UploadEvent) -> str:
    if e.blocked:
        return "blocked"
    if e.action == "upload":
        return "stored"
    return "served" if e.bytes is not None else "not found"


@router.get("/audit", dependencies=[Depends(require_admin)])
def audit(db: Session = Depends(get_db)):
    events = db.scalars(select(UploadEvent).order_by(UploadEvent.id.desc()).limit(200)).all()

    summary = {}
    for ep in ("vulnerable", "fixed"):
        rows = db.execute(
            select(
                func.count(),
                func.count().filter(UploadEvent.risk_score >= 50),
                func.count().filter(UploadEvent.blocked.is_(True)),
            ).where(UploadEvent.endpoint == ep)
        ).one()
        summary[ep] = {"events": rows[0], "high_risk": rows[1], "blocked": rows[2]}

    return {
        "summary": summary,
        "events": [{
            "id": e.id, "at": e.created_at.isoformat() if e.created_at else None,
            "endpoint": e.endpoint, "action": e.action, "ip": e.client_ip,
            "requested": e.requested_path, "resolved": e.resolved_path,
            "claimed": e.content_type_claimed, "detected": e.content_type_detected,
            "risk": e.risk_score, "blocked": e.blocked,
            "outcome": _outcome(e), "reasons": e.reasons,
        } for e in events],
    }


@router.get("/flag-integrity", dependencies=[Depends(require_admin)])
def flag_integrity(db: Session = Depends(get_db)):
    secret = db.scalars(select(Secret).where(Secret.label == "primary")).first()
    if secret is None:
        raise HTTPException(404, "flag not seeded yet")

    path = Path(settings.secret_flag_path)
    on_disk = path.read_text().strip() if path.is_file() else None
    disk_hash = hashlib.sha256(on_disk.encode()).hexdigest() if on_disk else None

    leaks = db.scalar(select(func.count()).where(
        UploadEvent.action == "download",
        UploadEvent.blocked.is_(False),
        UploadEvent.bytes.is_not(None),     # NULL = file was not served (404)
        UploadEvent.resolved_path.like("%secret.flag%"),
    ))
    return {
        "db_sha256": secret.flag_sha256,
        "disk_sha256": disk_hash,
        "consistent": disk_hash == secret.flag_sha256,
        "times_served_by_vulnerable_endpoint": leaks,
        "seeded_at": secret.created_at.isoformat() if secret.created_at else None,
    }


@router.get("", response_class=HTMLResponse, include_in_schema=False)
def dashboard():
    return (Path(__file__).resolve().parent.parent / "static" / "admin.html").read_text()
