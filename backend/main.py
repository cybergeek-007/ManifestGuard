from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api import router
from backend.config import Settings
from backend.installed_queue import InstalledScanQueue
from backend.request_policy import RequestPolicy
from backend.service import ScanService, service


def create_app(settings: Settings, scan_service: ScanService = service) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        queue = InstalledScanQueue(scan_service.database, scan_service, settings.retention_days)
        app.state.installed_queue = queue
        queue.start()
        try:
            yield
        finally:
            queue.close()

    app = FastAPI(
        title="ManifestGuard API",
        version="4.0.0",
        lifespan=lifespan,
        docs_url=None if settings.production else "/docs",
        redoc_url=None if settings.production else "/redoc",
        openapi_url=None if settings.production else "/openapi.json",
    )
    app.state.settings = settings
    app.state.scan_service = scan_service
    app.add_middleware(RequestPolicy, access_token=settings.access_token)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.allowed_origins),
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization", "Content-Type", "Accept", "X-AI-Provider", "X-AI-Api-Key",
            "X-AI-Model", "X-AI-Base-Url", "X-AI-Account-Id",
        ],
        expose_headers=["Retry-After", "X-Request-ID"],
    )

    app.include_router(router)
    return app


app = create_app(Settings.from_environment())
