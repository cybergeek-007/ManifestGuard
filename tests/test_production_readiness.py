from __future__ import annotations

import json
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.backup import backup_database
from backend.config import Settings
from backend.database import Database
from backend.main import create_app
from backend.request_policy import MAX_BODY_BYTES
from backend.service import ScanService

TOKEN = "workspace_key_for_automated_tests_1234"
ORIGIN = "https://workspace.example"
EXTENSION = {"id": "a" * 32, "name": "Notes", "version": "1.0", "installType": "development"}


class ProductionReadinessTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.database = Database(self.root / "workspace.sqlite")
        self.service = ScanService(self.root / "data", self.database)
        self.settings = Settings(True, TOKEN, (ORIGIN,), 0)
        self.headers = {"Authorization": f"Bearer {TOKEN}"}

    def client(self) -> TestClient:
        return TestClient(create_app(self.settings, self.service))

    def wait_for_result(self, client: TestClient, scan_id: str) -> dict:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            result = client.get(f"/api/scans/installed/{scan_id}", headers=self.headers).json()
            if result.get("status") in {"completed", "failed"}:
                return result
            time.sleep(0.02)
        self.fail("Installed scan did not reach a terminal status")

    def test_production_configuration_requires_token_persistent_path_and_https_origin(self) -> None:
        with patch.dict("os.environ", {"MANIFESTGUARD_MODE": "production"}, clear=True):
            with self.assertRaisesRegex(ValueError, "ACCESS_TOKEN"):
                Settings.from_environment()
            with patch.dict("os.environ", {"MANIFESTGUARD_ACCESS_TOKEN": TOKEN}):
                with self.assertRaisesRegex(ValueError, "DATA_DIR"):
                    Settings.from_environment()
                with patch.dict("os.environ", {"MANIFESTGUARD_DATA_DIR": str(self.root), "ALLOWED_ORIGINS": "*"}):
                    with self.assertRaisesRegex(ValueError, "HTTPS origins"):
                        Settings.from_environment()
                    with patch.dict("os.environ", {"ALLOWED_ORIGINS": ORIGIN}):
                        self.assertEqual(Settings.from_environment().retention_days, 30)

    def test_workspace_key_covers_private_reports_scans_and_mutations(self) -> None:
        scan = self.service.create_online_scan([EXTENSION], source="browser_inventory")
        report = f"/api/scans/{scan.scan_id}/reports/csv"
        with self.client() as client:
            self.assertEqual(client.get("/api/health").status_code, 200)
            self.assertEqual(client.get("/docs", headers=self.headers).status_code, 404)
            self.assertEqual(client.get(report, params={"key": TOKEN}).status_code, 401)
            self.assertEqual(client.post("/api/scans/installed", json={"extensions": [EXTENSION]}).status_code, 401)
            self.assertEqual(client.delete("/api/watchlist/" + EXTENSION["id"]).status_code, 401)
            self.assertEqual(client.get("/api/settings/ai/providers").status_code, 401)
            self.assertEqual(client.post("/api/settings/ai/models", json={"provider": "groq", "apiKey": "test"}).status_code, 401)
            self.assertEqual(client.get("/api/session", headers=self.headers).json(), {"authenticated": True})
            download = client.get(report, headers={**self.headers, "Origin": ORIGIN})
            self.assertEqual(download.status_code, 200)
            self.assertIn("Notes", download.text)
            self.assertEqual(download.headers["cache-control"], "no-store")
            self.assertEqual(download.headers["access-control-allow-origin"], ORIGIN)
            self.assertIn("x-request-id", download.headers)
            self.assertFalse(scan.report_dir.exists())

    def test_cors_allows_authorization_only_from_configured_origin(self) -> None:
        with self.client() as client:
            preflight = {
                "Origin": ORIGIN, "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "authorization,content-type",
            }
            self.assertEqual(client.options("/api/scans/installed", headers=preflight).status_code, 200)
            invalid = client.options("/api/scans/installed", headers={**preflight, "Origin": "https://other.example"})
            self.assertNotIn("access-control-allow-origin", invalid.headers)

    def test_payload_limit_applies_before_json_model_validation(self) -> None:
        with self.client() as client:
            result = client.post("/api/scans/installed", content=b" " * (MAX_BODY_BYTES + 1),
                                 headers={**self.headers, "Content-Type": "application/json"})
            self.assertEqual(result.status_code, 413)
            self.assertEqual(result.headers["x-request-id"], result.json()["requestId"])

    def test_storage_outage_returns_503_and_internal_error_is_correlated(self) -> None:
        with self.client() as client:
            with patch.object(self.database, "ready", side_effect=OSError):
                self.assertEqual(client.get("/api/health").status_code, 503)
            with patch.object(self.service, "watchlist_all", side_effect=RuntimeError("internal test text")):
                result = client.get("/api/watchlist", headers={**self.headers, "Origin": ORIGIN})
                self.assertEqual(result.status_code, 500)
                self.assertEqual(result.headers["x-request-id"], result.json()["requestId"])
                self.assertEqual(result.headers["access-control-allow-origin"], ORIGIN)
                self.assertNotIn("internal test text", result.text)

    def test_restart_recovers_running_scan_and_requires_resubmission_of_client_ai_key(self) -> None:
        static, ai = "a" * 32, "b" * 32
        self.assertTrue(self.database.enqueue_installed(static, [EXTENSION], False, False, 8))
        self.assertEqual(self.database.claim_installed_job()[0], static)
        self.assertTrue(self.database.enqueue_installed(ai, [EXTENSION], True, True, 8))
        with self.client() as client:
            recovered = self.wait_for_result(client, static)
            self.assertEqual((recovered["status"], recovered["processed"]), ("completed", 1))
            self.assertEqual(client.get(f"/api/scans/{static}", headers=self.headers).status_code, 200)
            interrupted = self.wait_for_result(client, ai)
            self.assertEqual(interrupted["status"], "failed")
            self.assertIn("retry", interrupted["error"])
        with closing(sqlite3.connect(self.root / "workspace.sqlite")) as connection:
            retained = connection.execute("SELECT payload_json FROM installed_jobs").fetchall()
        self.assertEqual(retained, [("{}",), ("{}",)])

    def test_worker_uses_client_ai_key_without_persisting_it(self) -> None:
        credential = "ai-test-key-in-memory-only"
        with self.client() as client, patch("backend.service.maybe_enrich_with_ai") as enrich:
            started = client.post(
                "/api/scans/installed", json={"extensions": [EXTENSION], "enableAi": True},
                headers={**self.headers, "X-AI-Provider": "openai", "X-AI-Api-Key": credential},
            )
            self.assertEqual(started.status_code, 202)
            scan_id = started.json()["scanId"]
            self.assertEqual(self.wait_for_result(client, scan_id)["status"], "completed")
            self.assertEqual(enrich.call_args.kwargs["ai_config"]["api_key"], credential)
        self.assertNotIn(credential, json.dumps(self.database.load_scan(scan_id)))
        for path in self.root.glob("workspace.sqlite*"):
            self.assertNotIn(credential.encode(), path.read_bytes())

    def test_queue_capacity_and_report_retention(self) -> None:
        scan_id, queued_id = "c" * 32, "d" * 32
        self.assertTrue(self.database.enqueue_installed(queued_id, [EXTENSION], False, False, 1))
        self.assertFalse(self.database.enqueue_installed(scan_id, [EXTENSION], False, False, 1))
        self.database.save_scan(scan_id, "2000-01-01T00:00:00+00:00", "completed", "store_scan", {"scan": {}})
        self.database.purge_old_scans("2026-01-01T00:00:00+00:00")
        self.assertIsNone(self.database.load_scan(scan_id))
        self.assertEqual(self.database.installed_job_status(queued_id)["status"], "queued")

    def test_backup_round_trips_workspace_data_and_refuses_to_overwrite(self) -> None:
        scan = self.service.create_online_scan([EXTENSION])
        target = self.root / "backup.sqlite"
        backup_database(self.root / "workspace.sqlite", target)
        self.assertIsNotNone(Database(target).load_scan(scan.scan_id))
        with self.assertRaises(FileExistsError):
            backup_database(self.root / "workspace.sqlite", target)

    def test_retention_does_not_reimport_a_legacy_report_on_restart(self) -> None:
        scan_id = "e" * 32
        folder = self.service.data_dir / scan_id
        folder.mkdir()
        (folder / f"{scan_id}.json").write_text(json.dumps({
            "scan": {"scanId": scan_id, "createdAt": "2000-01-01T00:00:00+00:00", "source": "store_scan"},
            "extensions": [],
        }), encoding="utf-8")
        self.assertEqual(self.database.migrate_legacy_reports(self.service.data_dir), 1)
        self.database.purge_old_scans("2026-01-01T00:00:00+00:00")
        self.assertEqual(self.database.migrate_legacy_reports(self.service.data_dir), 0)
        self.assertIsNone(self.database.load_scan(scan_id))


if __name__ == "__main__":
    unittest.main()
