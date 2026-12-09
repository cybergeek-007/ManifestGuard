"""ManifestGuard v5 — SQLite Persistence Layer.

Replaces the per-scan JSON-file registry with a single SQLite database.
Also hosts the extension fingerprint store (clone detection) and the
watchlist (continuous monitoring).

Design notes:
- Thread-safe via a threading.Lock around all SQLite operations
  (same pattern as delta_cache.py).
- Scan payloads are stored as JSON blobs in the shape produced by
  write_json_report: {"scan": {...summary...}, "extensions": [...detail...]},
  which ScanRecord.from_dict already knows how to parse.
- On first startup, legacy backend/data/<scan_id>/<scan_id>.json reports
  are migrated into the database automatically.
"""
from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TypedDict

from backend.config import data_directory

log = logging.getLogger(__name__)

_HEX_DIR = re.compile(r"^[a-f0-9]{12,32}$")


class WatchBaseline(TypedDict):
    permissions: list[str]
    domains: list[str]
    has_obfuscation: bool


class Database:
    """SQLite-backed store for scans, fingerprints, and the watchlist."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        default_path = str(data_directory() / "manifestguard.db")
        self._db_path = db_path or default_path
        self._lock = threading.Lock()
        self._init_db()

    # ── Setup ──────────────────────────────────────────────

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path)
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_db(self) -> None:
        os.makedirs(os.path.dirname(self._db_path), exist_ok=True)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS scans (
                        scan_id TEXT PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        status TEXT NOT NULL,
                        source TEXT NOT NULL,
                        payload_json TEXT NOT NULL
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_scans_created
                    ON scans(created_at DESC)
                """)
                conn.execute("CREATE TABLE IF NOT EXISTS legacy_imports (scan_id TEXT PRIMARY KEY)")
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS installed_jobs (
                        scan_id TEXT PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        status TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        requires_key INTEGER NOT NULL,
                        total INTEGER NOT NULL,
                        processed INTEGER NOT NULL DEFAULT 0,
                        attempts INTEGER NOT NULL DEFAULT 0,
                        error TEXT
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_installed_queue ON installed_jobs(status, created_at)")
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS extension_fingerprints (
                        extension_id TEXT NOT NULL,
                        version TEXT NOT NULL,
                        name TEXT NOT NULL,
                        simhash TEXT NOT NULL,
                        file_hashes_json TEXT NOT NULL,
                        js_file_count INTEGER NOT NULL,
                        total_js_bytes INTEGER NOT NULL,
                        recorded_at TEXT NOT NULL,
                        PRIMARY KEY (extension_id, version)
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS watchlist (
                        extension_id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        added_at TEXT NOT NULL,
                        last_version TEXT,
                        last_checked TEXT,
                        last_verdict TEXT,
                        last_check_status TEXT,
                        alerts_json TEXT NOT NULL DEFAULT '[]'
                    )
                """)
                columns = {column[1] for column in conn.execute("PRAGMA table_info(watchlist)")}
                if "last_check_status" not in columns:
                    conn.execute("ALTER TABLE watchlist ADD COLUMN last_check_status TEXT")
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS watchlist_baseline (
                        extension_id TEXT PRIMARY KEY,
                        permissions_json TEXT NOT NULL DEFAULT '[]',
                        domains_json TEXT NOT NULL DEFAULT '[]',
                        has_obfuscation INTEGER NOT NULL DEFAULT 0,
                        source_snapshot INTEGER NOT NULL DEFAULT 0,
                        updated_at TEXT NOT NULL
                    )
                """)
                baseline_columns = {column[1] for column in conn.execute("PRAGMA table_info(watchlist_baseline)")}
                if "source_snapshot" not in baseline_columns:
                    conn.execute("ALTER TABLE watchlist_baseline ADD COLUMN source_snapshot INTEGER NOT NULL DEFAULT 0")
                conn.commit()
            finally:
                conn.close()

    # ── Scans ──────────────────────────────────────────────

    def save_scan(
        self,
        scan_id: str,
        created_at: str,
        status: str,
        source: str,
        payload: dict[str, Any],
    ) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """INSERT OR REPLACE INTO scans
                       (scan_id, created_at, status, source, payload_json)
                       VALUES (?, ?, ?, ?, ?)""",
                    (scan_id, created_at, status, source, json.dumps(payload)),
                )
                conn.commit()
            finally:
                conn.close()

    def load_scan(self, scan_id: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT payload_json FROM scans WHERE scan_id = ?", (scan_id,)
                ).fetchone()
            finally:
                conn.close()
        if not row:
            return None
        try:
            return json.loads(row[0])
        except Exception:
            return None

    def load_all_scans(self) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT payload_json FROM scans ORDER BY created_at ASC"
                ).fetchall()
            finally:
                conn.close()
        payloads: list[dict[str, Any]] = []
        for (raw,) in rows:
            try:
                payloads.append(json.loads(raw))
            except Exception:
                continue
        return payloads

    def list_scan_summaries(self, source: str, limit: int) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """SELECT json_extract(payload_json, '$.scan') FROM scans
                       WHERE source = ? ORDER BY created_at DESC LIMIT ?""",
                    (source, limit),
                ).fetchall()
            finally:
                conn.close()
        return [json.loads(row[0]) for row in rows if row[0]]

    def ready(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("SELECT 1 FROM scans LIMIT 1").fetchone()
            finally:
                conn.close()

    def enqueue_installed(
        self, scan_id: str, extensions: list[dict[str, Any]], enable_ai: bool,
        requires_key: bool, capacity: int,
    ) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                pending = conn.execute(
                    "SELECT COUNT(*) FROM installed_jobs WHERE status IN ('queued', 'running')"
                ).fetchone()[0]
                if pending >= capacity:
                    return False
                conn.execute(
                    """INSERT INTO installed_jobs
                       (scan_id, created_at, updated_at, status, payload_json, requires_key, total)
                       VALUES (?, ?, ?, 'queued', ?, ?, ?)""",
                    (scan_id, now, now, json.dumps({"extensions": extensions, "enableAi": enable_ai}),
                     int(requires_key), len(extensions)),
                )
                conn.commit()
                return True
            finally:
                conn.close()

    def recover_installed_jobs(self) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """UPDATE installed_jobs SET status = 'completed', processed = total,
                       payload_json = '{}', updated_at = ? WHERE status = 'running'
                       AND scan_id IN (SELECT scan_id FROM scans)""", (now,),
                )
                conn.execute(
                    """UPDATE installed_jobs SET status = 'queued', processed = 0, updated_at = ?
                       WHERE status = 'running' AND requires_key = 0 AND attempts < 2""", (now,),
                )
                conn.execute(
                    """UPDATE installed_jobs SET status = 'failed', payload_json = '{}',
                       error = 'Scan interrupted. Start a new scan to retry.', updated_at = ?
                       WHERE status = 'running' OR (status = 'queued' AND requires_key = 1)""", (now,),
                )
                conn.commit()
            finally:
                conn.close()

    def claim_installed_job(self) -> tuple[str, dict[str, Any], bool] | None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    """SELECT scan_id, payload_json, requires_key FROM installed_jobs
                       WHERE status = 'queued' ORDER BY created_at, scan_id LIMIT 1"""
                ).fetchone()
                if row is None:
                    return None
                conn.execute(
                    """UPDATE installed_jobs SET status = 'running', attempts = attempts + 1,
                       updated_at = ? WHERE scan_id = ?""",
                    (datetime.now(timezone.utc).isoformat(), row[0]),
                )
                conn.commit()
                return row[0], json.loads(row[1]), bool(row[2])
            finally:
                conn.close()

    def update_installed_job(
        self, scan_id: str, *, processed: int | None = None, status: str = "running", error: str | None = None,
    ) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """UPDATE installed_jobs SET processed = COALESCE(?, processed), status = ?,
                       error = ?, updated_at = ?, payload_json = CASE WHEN ? = 'running'
                       THEN payload_json ELSE '{}' END WHERE scan_id = ? AND status = 'running'""",
                    (processed, status, error, datetime.now(timezone.utc).isoformat(), status, scan_id),
                )
                conn.commit()
            finally:
                conn.close()

    def installed_job_status(self, scan_id: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT status, processed, total, error FROM installed_jobs WHERE scan_id = ?", (scan_id,)
                ).fetchone()
            finally:
                conn.close()
        if row is None:
            return None
        return {"scanId": scan_id, "status": row[0], "processed": row[1], "total": row[2], "error": row[3]}

    def purge_old_scans(self, cutoff: str) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """DELETE FROM scans WHERE created_at < ? AND scan_id NOT IN
                       (SELECT scan_id FROM installed_jobs WHERE status IN ('queued', 'running'))""", (cutoff,),
                )
                conn.execute(
                    """DELETE FROM installed_jobs WHERE (status = 'failed' AND updated_at < ?)
                       OR (status = 'completed' AND scan_id NOT IN (SELECT scan_id FROM scans))""", (cutoff,),
                )
                conn.commit()
            finally:
                conn.close()

    def scan_stats(self) -> dict[str, Any]:
        """Lightweight aggregate stats for the fleet overview / public stats."""
        with self._lock:
            conn = self._connect()
            try:
                scan_count = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
                fingerprint_count = conn.execute(
                    "SELECT COUNT(DISTINCT extension_id) FROM extension_fingerprints"
                ).fetchone()[0]
                watchlist_count = conn.execute("SELECT COUNT(*) FROM watchlist").fetchone()[0]
            finally:
                conn.close()
        return {
            "totalScans": scan_count,
            "uniqueExtensionsFingerprinted": fingerprint_count,
            "watchlistSize": watchlist_count,
        }

    # ── Extension fingerprints (clone detection) ───────────

    def save_fingerprint(
        self,
        extension_id: str,
        version: str,
        name: str,
        simhash: str,
        file_hashes: list[str],
        js_file_count: int,
        total_js_bytes: int,
    ) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """INSERT OR REPLACE INTO extension_fingerprints
                       (extension_id, version, name, simhash, file_hashes_json,
                        js_file_count, total_js_bytes, recorded_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        extension_id,
                        version,
                        name,
                        simhash,
                        json.dumps(file_hashes),
                        js_file_count,
                        total_js_bytes,
                        datetime.now(timezone.utc).isoformat(),
                    ),
                )
                conn.commit()
            finally:
                conn.close()

    def load_all_fingerprints(self, exclude_extension_id: str | None = None) -> list[dict[str, Any]]:
        """Load the latest fingerprint per extension (optionally excluding one ID)."""
        query = """
            SELECT extension_id, version, name, simhash, file_hashes_json,
                   js_file_count, total_js_bytes
            FROM extension_fingerprints f
            WHERE recorded_at = (
                SELECT MAX(recorded_at) FROM extension_fingerprints
                WHERE extension_id = f.extension_id
            )
        """
        params: tuple[Any, ...] = ()
        if exclude_extension_id:
            query += " AND extension_id != ?"
            params = (exclude_extension_id,)
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(query, params).fetchall()
            finally:
                conn.close()
        results: list[dict[str, Any]] = []
        for row in rows:
            try:
                results.append(
                    {
                        "extension_id": row[0],
                        "version": row[1],
                        "name": row[2],
                        "simhash": row[3],
                        "file_hashes": json.loads(row[4]),
                        "js_file_count": row[5],
                        "total_js_bytes": row[6],
                    }
                )
            except Exception:
                continue
        return results

    # ── Watchlist ──────────────────────────────────────────

    def watchlist_add(
        self, extension_id: str, name: str, version: str | None, verdict: str | None,
        *, check_status: str | None = None, baseline: WatchBaseline | None = None,
    ) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(
                    """INSERT OR IGNORE INTO watchlist
                       (extension_id, name, added_at, last_version, last_checked, last_verdict, last_check_status)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (
                        extension_id,
                        name,
                        now,
                        version,
                        now if check_status else None,
                        verdict,
                        check_status,
                    ),
                )
                inserted = cursor.rowcount > 0
                if inserted and baseline is not None:
                    self._write_watch_baseline(conn, extension_id, baseline, now)
                conn.commit()
                return inserted
            finally:
                conn.close()

    def watchlist_remove(self, extension_id: str) -> bool:
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute("DELETE FROM watchlist WHERE extension_id = ?", (extension_id,))
                conn.execute("DELETE FROM watchlist_baseline WHERE extension_id = ?", (extension_id,))
                conn.commit()
                return cursor.rowcount > 0
            finally:
                conn.close()

    def watchlist_all(self) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """SELECT extension_id, name, added_at, last_version,
                              last_checked, last_verdict, alerts_json, last_check_status
                       FROM watchlist ORDER BY added_at DESC"""
                ).fetchall()
            finally:
                conn.close()
        entries: list[dict[str, Any]] = []
        for row in rows:
            try:
                alerts = json.loads(row[6])
            except Exception:
                alerts = []
            entries.append(
                {
                    "extensionId": row[0],
                    "name": row[1],
                    "addedAt": row[2],
                    "lastVersion": row[3],
                    "lastChecked": row[4],
                    "lastVerdict": row[5],
                    "lastCheckStatus": row[7],
                    "alerts": alerts,
                }
            )
        return entries

    def watchlist_update(
        self,
        extension_id: str,
        version: str | None,
        verdict: str | None,
        new_alerts: list[dict[str, Any]],
        *,
        check_status: str = "complete",
        baseline: WatchBaseline | None = None,
        name: str | None = None,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT alerts_json FROM watchlist WHERE extension_id = ?", (extension_id,)
                ).fetchone()
                if row is None:
                    return
                try:
                    alerts = json.loads(row[0])
                except Exception:
                    alerts = []
                alerts = (new_alerts + alerts)[:50]  # newest first, cap history
                conn.execute(
                    """UPDATE watchlist
                       SET name = COALESCE(?, name),
                           last_version = COALESCE(?, last_version),
                           last_verdict = COALESCE(?, last_verdict),
                           last_checked = ?, last_check_status = ?,
                           alerts_json = ?
                       WHERE extension_id = ?""",
                    (name, version, verdict, now, check_status, json.dumps(alerts), extension_id),
                )
                if baseline is not None:
                    self._write_watch_baseline(conn, extension_id, baseline, now)
                conn.commit()
            finally:
                conn.close()

    @staticmethod
    def _write_watch_baseline(
        conn: sqlite3.Connection, extension_id: str, baseline: WatchBaseline, now: str,
    ) -> None:
        conn.execute(
            """INSERT OR REPLACE INTO watchlist_baseline
               (extension_id, permissions_json, domains_json, has_obfuscation, updated_at, source_snapshot)
               VALUES (?, ?, ?, ?, ?, 1)""",
            (extension_id, json.dumps(baseline["permissions"]), json.dumps(baseline["domains"]),
             int(baseline["has_obfuscation"]), now),
        )

    def watchlist_get_baseline(self, extension_id: str) -> WatchBaseline | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """SELECT permissions_json, domains_json, has_obfuscation
                       FROM watchlist_baseline WHERE extension_id = ? AND source_snapshot = 1""",
                    (extension_id,),
                ).fetchone()
            finally:
                conn.close()
        if not row:
            return None
        try:
            return {
                "permissions": json.loads(row[0]),
                "domains": json.loads(row[1]),
                "has_obfuscation": bool(row[2]),
            }
        except Exception:
            return None

    # ── Legacy migration ───────────────────────────────────

    def migrate_legacy_reports(self, data_dir: Path) -> int:
        """Import legacy per-scan JSON reports into SQLite (idempotent).

        Legacy layout: backend/data/<scan_id>/<scan_id>.json with the shape
        {"scan": {...}, "extensions": [...]}. Existing scan_ids are skipped.
        """
        migrated = 0
        data_root = data_dir.resolve()
        with self._lock:
            conn = self._connect()
            try:
                imported = {row[0] for row in conn.execute("SELECT scan_id FROM legacy_imports")}
            finally:
                conn.close()
        for report_file in sorted(data_dir.glob("*/*.json")):
            scan_id = report_file.parent.name
            if not _HEX_DIR.fullmatch(scan_id) or report_file.stem != scan_id or scan_id in imported:
                continue
            if not report_file.resolve().is_relative_to(data_root):
                continue
            try:
                payload = json.loads(report_file.read_text(encoding="utf-8"))
                scan_meta = payload.get("scan", payload)
                if not isinstance(scan_meta, dict) or scan_meta.get("scanId", scan_id) != scan_id:
                    continue
            except (AttributeError, OSError, ValueError):
                continue
            with self._lock:
                conn = self._connect()
                try:
                    marker = conn.execute("INSERT OR IGNORE INTO legacy_imports VALUES (?)", (scan_id,))
                    if marker.rowcount:
                        cursor = conn.execute(
                            """INSERT OR IGNORE INTO scans
                               (scan_id, created_at, status, source, payload_json) VALUES (?, ?, ?, ?, ?)""",
                            (scan_id, str(scan_meta.get("createdAt", datetime.now(timezone.utc).isoformat())),
                             str(scan_meta.get("status", "completed")), str(scan_meta.get("source", "online_scan")),
                             json.dumps(payload)),
                        )
                        migrated += cursor.rowcount
                    conn.commit()
                finally:
                    conn.close()
        if migrated:
            log.info("Migrated %d legacy JSON scan report(s) into SQLite", migrated)
        return migrated


# Module-level singleton
database = Database()
