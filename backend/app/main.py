from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .api.routes import router
from .config import FRONTEND_DIR
from .db import init_db

app = FastAPI(
    title="Threat Intelligence URL Reputation Dashboard",
    version="1.0.0",
    description="Aggregates public threat feeds and analyzes suspicious URLs, domains, and IPs.",
)

app.include_router(router)
app.mount("/app", StaticFiles(directory=FRONTEND_DIR), name="frontend")


@app.on_event("startup")
def startup() -> None:
    init_db()


@app.get("/")
def index() -> FileResponse:
    return FileResponse(FRONTEND_DIR / "index.html")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
