"""A single-worker SQLite queue for installed-extension scans."""
from __future__ import annotations

import logging
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from backend.database import Database
from backend.service import ScanService

log = logging.getLogger(__name__)
QUEUE_CAPACITY = 8


class InstalledScanQueue:
    def __init__(self, database: Database, scan_service: ScanService, retention_days: int) -> None:
        self.database = database
        self.service = scan_service
        self.retention_days = retention_days
        self._credentials: dict[str, dict[str, str]] = {}
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stopping = threading.Event()
        self._worker = threading.Thread(target=self._run, name="installed-scan-worker", daemon=True)

    def start(self) -> None:
        self.database.recover_installed_jobs()
        self._worker.start()

    def close(self) -> None:
        self._stopping.set()
        self._wake.set()
        self._worker.join(timeout=5)

    @property
    def ready(self) -> bool:
        return self._worker.is_alive() and not self._stopping.is_set()

    def submit(
        self, extensions: list[dict[str, Any]], enable_ai: bool, ai_config: dict[str, str] | None,
    ) -> str | None:
        scan_id = uuid.uuid4().hex
        with self._lock:
            if not self.database.enqueue_installed(scan_id, extensions, enable_ai, bool(ai_config), QUEUE_CAPACITY):
                return None
            if ai_config:
                self._credentials[scan_id] = ai_config
        self._wake.set()
        return scan_id

    def _run(self) -> None:
        next_cleanup = 0.0
        while not self._stopping.is_set():
            self._wake.clear()
            try:
                if self.retention_days and time.monotonic() >= next_cleanup:
                    cutoff = datetime.now(timezone.utc) - timedelta(days=self.retention_days)
                    self.database.purge_old_scans(cutoff.isoformat())
                    next_cleanup = time.monotonic() + 3600
                with self._lock:
                    job = self.database.claim_installed_job()
                    ai_config = self._credentials.pop(job[0], None) if job else None
                if job is not None:
                    self._execute(*job, ai_config)
                    continue
            except Exception:
                log.exception("Installed scan worker could not process its queue")
            self._wake.wait(1)

    def _execute(
        self, scan_id: str, payload: dict[str, Any], requires_key: bool, ai_config: dict[str, str] | None,
    ) -> None:
        if requires_key and not ai_config:
            self.database.update_installed_job(
                scan_id, status="failed", error="AI credentials expired. Start a new scan to retry.",
            )
            return
        started = time.monotonic()
        try:
            scan = self.service.create_online_scan(
                payload["extensions"],
                enable_ai=payload["enableAi"],
                ai_config=ai_config,
                source="browser_inventory",
                scan_id=scan_id,
                on_progress=lambda count: self.database.update_installed_job(scan_id, processed=count),
            )
            self.database.update_installed_job(scan_id, processed=len(scan.findings), status="completed")
            log.info("scan_id=%s result=completed duration_ms=%.0f", scan_id, (time.monotonic() - started) * 1000)
        except Exception as error:
            log.error("scan_id=%s result=failed error_type=%s", scan_id, type(error).__name__)
            self.database.update_installed_job(
                scan_id, status="failed", error="Scan failed. Start a new scan to retry.",
            )
