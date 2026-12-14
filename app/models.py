import uuid

from sqlalchemy import BigInteger, Boolean, Column, DateTime, Integer, String, func
from sqlalchemy.dialects.postgresql import UUID

from .db import Base


class UploadEvent(Base):
    """Audit trail for every upload/download on BOTH endpoints."""
    __tablename__ = "upload_events"

    id = Column(Integer, primary_key=True)
    endpoint = Column(String(16), nullable=False)          # vulnerable | fixed
    action = Column(String(16), nullable=False)            # upload | download
    client_ip = Column(String(64))
    requested_path = Column(String(1024))
    resolved_path = Column(String(1024))
    content_type_claimed = Column(String(128))
    content_type_detected = Column(String(128))
    bytes = Column(BigInteger)
    blocked = Column(Boolean, default=False)
    risk_score = Column(Integer, default=0)
    reasons = Column(String(512))
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class FixedUpload(Base):
    """Metadata for files accepted by the hardened endpoint."""
    __tablename__ = "fixed_uploads"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    original_filename = Column(String(512))
    stored_name = Column(String(64), nullable=False)
    content_type = Column(String(128), nullable=False)
    sha256 = Column(String(64), nullable=False)
    size = Column(BigInteger, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Secret(Base):
    """Seeded flag. Plaintext is never served over HTTP; only its hash."""
    __tablename__ = "secrets"

    id = Column(Integer, primary_key=True)
    label = Column(String(64), unique=True, nullable=False)
    flag = Column(String(256), nullable=False)
    flag_sha256 = Column(String(64), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
