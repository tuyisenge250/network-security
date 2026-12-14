from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI

from .config import settings
from .db import Base, engine, wait_for_db
from .routers import admin, fixed_upload, vulnerable_upload


@asynccontextmanager
async def lifespan(_: FastAPI):
    wait_for_db()
    Base.metadata.create_all(bind=engine)
    for d in (settings.vulnerable_storage_dir, settings.fixed_storage_dir):
        Path(d).mkdir(parents=True, exist_ok=True)
    yield


app = FastAPI(title="Web Security Lab 1: File Upload (UploadSentinel)", lifespan=lifespan)
app.include_router(vulnerable_upload.router)
app.include_router(fixed_upload.router)
app.include_router(admin.router)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/")
def index():
    return {
        "lab": "Web Security Lab 1: file upload",
        "student_id": settings.student_id,
        "endpoints": {
            "POST /vulnerable/upload": "intentionally insecure",
            "GET  /vulnerable/files/{filename}": "intentionally insecure",
            "POST /fixed/upload": "hardened",
            "GET  /fixed/files/{uuid}": "hardened",
            "GET  /admin": "UploadSentinel dashboard (X-Admin-Key)",
        },
    }
