"""Routes for scans, reports, watchlist checks, and AI settings."""
from __future__ import annotations

import os
import re
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from starlette.background import BackgroundTask
from pydantic import BaseModel, Field, field_validator

from backend.service import ScanService

_EXT_ID_RE = re.compile(r"^[a-p]{32}$")
_SCAN_ID_RE = re.compile(r"^[a-f0-9]{12,32}$")
_VALID_FORMATS = frozenset({"csv", "json", "html", "pdf"})

router = APIRouter(prefix="/api", tags=["manifestguard"])


def get_scan_service(request: Request) -> ScanService:
    return request.app.state.scan_service


WorkspaceService = Annotated[ScanService, Depends(get_scan_service)]


class OnlineExtensionData(BaseModel):
    id: str
    name: str = Field(default="Unknown", max_length=512)
    version: str = Field(default="", max_length=64)
    description: str = Field(default="", max_length=4096)
    permissions: list[Annotated[str, Field(max_length=2048)]] = Field(default_factory=list, max_length=2000)
    hostPermissions: list[Annotated[str, Field(max_length=2048)]] = Field(default_factory=list, max_length=2000)
    enabled: bool = True
    installType: str = Field(default="normal", max_length=32)
    homepageUrl: str = Field(default="", max_length=2048)

    @field_validator("id")
    @classmethod
    def validate_extension_id(cls, v: str) -> str:
        if not _EXT_ID_RE.fullmatch(v):
            raise ValueError(f"Invalid extension ID format: must be 32 lowercase a-p chars")
        return v


class OnlineScanRequest(BaseModel):
    extensions: list[OnlineExtensionData]
    enableAi: bool = False
    enableDeepScan: bool = True  # v4: always on, kept for backward compat

    @field_validator("extensions")
    @classmethod
    def validate_extension_count(cls, v: list[OnlineExtensionData]) -> list[OnlineExtensionData]:
        if len(v) > 100:
            raise ValueError("Too many extensions (max 100)")
        if len(v) == 0:
            raise ValueError("At least one extension is required")
        if len({extension.id for extension in v}) != len(v):
            raise ValueError("Extension IDs must be unique")
        return v


@router.get("/health")
def healthcheck(request: Request) -> dict[str, str]:
    queue = request.app.state.installed_queue
    if not queue.ready:
        raise HTTPException(status_code=503, detail="Scan worker is unavailable.")
    try:
        queue.database.ready()
    except Exception as error:
        raise HTTPException(status_code=503, detail="Scan storage is unavailable.") from error
    return {"status": "ok", "version": "4.0.0"}


@router.get("/session")
def get_session(request: Request) -> dict[str, bool]:
    return {"authenticated": bool(request.app.state.settings.access_token)}


@router.post("/scans/online")
def create_online_scan(payload: OnlineScanRequest, request: Request, service: WorkspaceService) -> dict:
    """Accept extension metadata from companion browser extension.

    Downloads CRX from Google servers for deep source code analysis.
    Runs collusion graph, intel burst, and delta cache analysis.
    Deep scan is always enabled in v4.
    """
    scan = service.create_online_scan(
        [ext.model_dump() for ext in payload.extensions],
        enable_ai=payload.enableAi,
        ai_config=_extract_ai_config(request) if payload.enableAi else None,
        source="browser_inventory",
    )
    return scan.to_summary_dict()


@router.post("/scans/installed", status_code=202)
def start_installed_scan(payload: OnlineScanRequest, request: Request) -> dict:
    queue = request.app.state.installed_queue
    if not queue.ready:
        raise HTTPException(status_code=503, detail="Scan worker is unavailable.", headers={"Retry-After": "5"})
    scan_id = queue.submit(
        [ext.model_dump() for ext in payload.extensions],
        payload.enableAi,
        _extract_ai_config(request) if payload.enableAi else None,
    )
    if scan_id is None:
        raise HTTPException(status_code=429, detail="The scan queue is full. Try again later.", headers={"Retry-After": "15"})
    return {"scanId": scan_id, "status": "queued", "processed": 0, "total": len(payload.extensions)}


@router.get("/scans/installed/{scan_id}")
def installed_scan_status(scan_id: str, request: Request) -> dict:
    if not _SCAN_ID_RE.fullmatch(scan_id):
        raise HTTPException(status_code=404, detail="This scan is no longer available.")
    queue = request.app.state.installed_queue
    status = queue.database.installed_job_status(scan_id)
    if status is not None:
        return status
    scan = queue.service.get_scan(scan_id)
    if scan is None or scan.source != "browser_inventory":
        raise HTTPException(status_code=404, detail="This scan is no longer available.")
    total = len(scan.findings)
    return {"scanId": scan_id, "status": "completed", "processed": total, "total": total}


class SingleScanRequest(BaseModel):
    extensionId: str
    enableAi: bool = False

    @field_validator("extensionId")
    @classmethod
    def validate_extension_id(cls, v: str) -> str:
        if not _EXT_ID_RE.fullmatch(v):
            raise ValueError("Invalid extension ID format: must be 32 lowercase a-p chars")
        return v


@router.post("/scans/single")
def create_single_scan(req: SingleScanRequest, request: Request, service: WorkspaceService):
    ai_config = _extract_ai_config(request) if req.enableAi else None
    result = service.create_single_extension_scan(req.extensionId, req.enableAi, ai_config=ai_config)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result


class LocalScanRequest(BaseModel):
    enableAi: bool = False


@router.post("/scans/local")
def create_local_scan(req: LocalScanRequest, request: Request, service: WorkspaceService):
    if (
        request.app.state.settings.production
        or os.getenv("MANIFESTGUARD_ENABLE_LOCAL_SCAN") != "1"
        or request.client is None
        or request.client.host not in {"127.0.0.1", "::1"}
        or request.url.hostname not in {"localhost", "127.0.0.1", "::1"}
    ):
        raise HTTPException(status_code=403, detail="Local disk scanning requires a local backend with file scanning enabled.")
    try:
        ai_config = _extract_ai_config(request)
        result = service.create_local_scan(req.enableAi, ai_config=ai_config)
        return result.to_summary_dict()
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except PermissionError:
        raise HTTPException(status_code=403, detail="The backend account cannot read its Chrome extension directory.")



@router.get("/scans")
def list_scans(service: WorkspaceService, limit: int = Query(default=50, ge=1, le=100)) -> list[dict]:
    return service.list_scan_summaries("store_scan", limit)


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, service: WorkspaceService) -> dict:
    if not _SCAN_ID_RE.fullmatch(scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID format")
    scan = service.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan.to_detail_dict()


@router.get("/scans/{scan_id}/extensions")
def get_scan_extensions(scan_id: str, service: WorkspaceService) -> list[dict]:
    if not _SCAN_ID_RE.fullmatch(scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID format")
    scan = service.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return [finding.to_inventory_dict() for finding in scan.findings]


@router.get("/scans/{scan_id}/extensions/{extension_id}")
def get_extension(scan_id: str, extension_id: str, service: WorkspaceService) -> dict:
    if not _SCAN_ID_RE.fullmatch(scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID format")
    finding = service.get_extension(scan_id, extension_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Extension not found")
    return finding.to_detail_dict()


class ChatPayload(BaseModel):
    message: str = Field(..., min_length=1, max_length=1000)


@router.post("/scans/{scan_id}/extensions/{extension_id}/chat")
async def chat_with_extension_ai(
    scan_id: str, extension_id: str, payload: ChatPayload, request: Request, service: WorkspaceService,
) -> dict:
    if not _SCAN_ID_RE.fullmatch(scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID format")
    finding = service.get_extension(scan_id, extension_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Extension not found")

    ai_config = _extract_ai_config(request)
    from backend.ai import chat_about_extension
    reply = await chat_about_extension(finding.to_detail_dict(), payload.message, ai_config)
    return {"reply": reply}



@router.get("/scans/{scan_id}/extensions/{extension_id}/recommendations")
def get_recommendations(scan_id: str, extension_id: str, service: WorkspaceService) -> list[dict]:
    """Get safe alternative recommendations for a flagged extension."""
    if not _SCAN_ID_RE.fullmatch(scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID format")
    finding = service.get_extension(scan_id, extension_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Extension not found")
    return finding.recommendations




@router.get("/scans/{scan_id}/reports/{format_name}")
def get_report(scan_id: str, format_name: str, service: WorkspaceService) -> FileResponse:
    if not _SCAN_ID_RE.fullmatch(scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID format")
    if format_name not in _VALID_FORMATS:
        raise HTTPException(status_code=400, detail=f"Invalid format. Must be one of: {', '.join(_VALID_FORMATS)}")

    scratch = TemporaryDirectory(prefix="manifestguard-export-")
    try:
        report = service.export_report(scan_id, format_name, Path(scratch.name))
        if not report:
            raise HTTPException(status_code=404, detail="Scan not found")
    except Exception:
        scratch.cleanup()
        raise

    media_types = {
        "csv": "text/csv",
        "json": "application/json",
        "html": "text/html",
        "pdf": "application/pdf",
    }
    return FileResponse(
        report,
        media_type=media_types.get(format_name, "application/octet-stream"),
        filename=report.name,
        background=BackgroundTask(scratch.cleanup),
    )


# ── Watchlist / continuous monitoring ───────────────────────


class WatchlistAddRequest(BaseModel):
    extensionId: str

    @field_validator("extensionId")
    @classmethod
    def validate_extension_id(cls, v: str) -> str:
        if not _EXT_ID_RE.fullmatch(v):
            raise ValueError("Invalid extension ID format: must be 32 lowercase a-p chars")
        return v


@router.get("/watchlist")
def list_watchlist(service: WorkspaceService) -> list[dict]:
    return service.watchlist_all()


@router.post("/watchlist")
def add_to_watchlist(req: WatchlistAddRequest, service: WorkspaceService) -> dict:
    result = service.watchlist_add(req.extensionId)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result


@router.delete("/watchlist/{extension_id}")
def remove_from_watchlist(extension_id: str, service: WorkspaceService) -> dict:
    if not _EXT_ID_RE.fullmatch(extension_id):
        raise HTTPException(status_code=400, detail="Invalid extension ID format")
    return service.watchlist_remove(extension_id)


@router.post("/watchlist/{extension_id}/check")
def check_watched_extension(extension_id: str, service: WorkspaceService) -> dict:
    if not _EXT_ID_RE.fullmatch(extension_id):
        raise HTTPException(status_code=400, detail="Invalid extension ID format")
    result = service.watchlist_check(extension_id)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result


@router.post("/watchlist/check-all")
def check_all_watched(service: WorkspaceService) -> list[dict]:
    return service.watchlist_check_all()


# ── Public stats ────────────────────────────────────────────


@router.get("/stats")
def public_stats(service: WorkspaceService) -> dict:
    """Aggregate stats for the landing/fleet overview (no PII)."""
    return service.database.scan_stats()


# ── AI provider settings ────────────────────────────────────


def _extract_ai_config(request: Request) -> dict[str, str] | None:
    """Extract AI provider config from request headers.

    Users send their API key and provider choice via headers so keys
    are never persisted on the server.
    """
    api_key = request.headers.get("x-ai-api-key", "")
    if not api_key:
        return None
    return {
        "provider": request.headers.get("x-ai-provider", "custom"),
        "api_key": api_key,
        "model": request.headers.get("x-ai-model", ""),
        "base_url": request.headers.get("x-ai-base-url", ""),
        "account_id": request.headers.get("x-ai-account-id", ""),
    }


class AIProviderPayload(BaseModel):
    provider: str
    apiKey: str
    model: str = ""
    baseUrl: str = ""
    accountId: str = ""

    def to_config(self) -> dict[str, str]:
        return {
            "provider": self.provider,
            "api_key": self.apiKey,
            "model": self.model,
            "base_url": self.baseUrl,
            "account_id": self.accountId,
        }


@router.post("/settings/ai/test")
async def test_ai_provider(payload: AIProviderPayload) -> dict:
    """Test a user-provided AI provider connection."""
    from backend.ai import test_ai_connection
    return await test_ai_connection(payload.to_config())


@router.post("/settings/ai/models")
async def list_ai_models(payload: AIProviderPayload) -> dict:
    """Fetch the provider's model catalog using request credentials."""
    from backend.ai import discover_ai_models
    return await discover_ai_models(payload.to_config())


@router.get("/settings/ai/providers")
def list_ai_providers() -> list[dict]:
    """Return available AI provider presets."""
    from backend.ai import PROVIDER_PRESETS
    return [
        {"id": pid, "baseUrl": preset["base_url"], "defaultModel": preset["default_model"]}
        for pid, preset in PROVIDER_PRESETS.items()
    ]
