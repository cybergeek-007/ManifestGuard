from __future__ import annotations

import io
import json
import sqlite3
import tempfile
import threading
import time
import unittest
import zipfile
from csv import DictReader
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient

import httpx

from backend.ai import build_ai_summary, discover_ai_models, test_ai_connection
from backend.crx_analyzer import CrxDownloadResult, extract_crx
from backend.database import Database
from backend.intel_burst import DomainIntelResult, IntelBurstReport, compute_anomaly_boost
from backend.main import app, create_app
from backend.models import SuspiciousSignal
from backend.reputation import ReputationResult, _scrape_cws_page
from backend.reports import write_csv_report
from backend.scanner import analyze_codebase, choose_verdict, compute_anomaly_score
from backend.service import ScanService
from backend.store import StoreLookupResult, lookup_store_status

EXTENSION_ID = "a" * 32


class ScoringRegressionTests(unittest.TestCase):
    def test_password_selector_detection_on_a_minified_line(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "form.js").write_text(
                "document.querySelector('.button');" * 2500
                + """document.querySelector('input[type="password"]').value;""",
                encoding="utf-8",
            )
            signals, _, _, _ = analyze_codebase(root, {"name": "Form helper"}, [], [])
        self.assertTrue(any(signal.code == "credential_access" for signal in signals))

    def test_browser_capabilities_do_not_add_behavioral_risk(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "shortcuts.js").write_text("document.addEventListener('keydown', handleShortcut);", encoding="utf-8")
            (root / "capture.js").write_text("chrome.tabs.captureVisibleTab();", encoding="utf-8")
            (root / "clipboard.js").write_text("navigator.clipboard.readText();", encoding="utf-8")
            (root / "settings.json").write_text('{"documentation":"https://example.com"}', encoding="utf-8")
            permissions = ["tabs", "webRequest", "cookies", "clipboardRead"]
            hosts = ["<all_urls>"]
            signals, _, _, _ = analyze_codebase(root, {"name": "Notes"}, permissions, hosts)
        self.assertTrue({"keylogger_pattern", "screen_capture", "clipboard_theft"} <= {signal.code for signal in signals})
        score = compute_anomaly_score(signals, 0, "unavailable_or_removed")
        self.assertEqual(score, 0)
        self.assertEqual(choose_verdict(95, score, 0, "unavailable_or_removed")[0], "low_concern")

    def test_repeated_heuristics_do_not_stack_and_confirmed_intel_still_wins(self) -> None:
        signals = [SuspiciousSignal("repackaged_clone", "Similar code", 20, "Shared code")] * 3
        self.assertEqual(compute_anomaly_score(signals, 0, "listed"), 20)
        self.assertEqual(choose_verdict(0, 0, 0, "listed", source_reviewed=False)[0], "unknown")
        self.assertEqual(choose_verdict(0, 0, 1, "listed", source_reviewed=False)[0], "known_malicious")

    def test_domain_boost_deduplicates_sources_and_excludes_pulse_mentions(self) -> None:
        results = [
            DomainIntelResult("example.test", "virustotal", True, 0.2, "", ""),
            DomainIntelResult("example.test", "urlscan", True, 0.8, "", ""),
            DomainIntelResult("another.test", "alienvault_otx", True, 0.1, "", ""),
        ]
        self.assertEqual(compute_anomaly_boost(IntelBurstReport(results=results, malicious_count=3)), 12)


class PackageAndListingTests(unittest.TestCase):
    def test_zip_reader_accepts_a_crx_prefix(self) -> None:
        package = io.BytesIO()
        with zipfile.ZipFile(package, "w") as archive:
            archive.writestr("manifest.json", '{"name":"Reader"}')
            archive.writestr("_locales/en/messages.json", '{"name":{"message":"Reader"}}')
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            self.assertTrue(extract_crx(io.BytesIO(b"Cr24" + b"\0" * 24 + package.getvalue()), root))
            self.assertTrue((root / "_locales" / "en" / "messages.json").is_file())

    def test_store_unknown_application_takes_precedence_over_app_element(self) -> None:
        response = f'<gupdate xmlns="test"><app appid="{EXTENSION_ID}"><updatecheck status="error-unknownApplication"/></app></gupdate>'
        with patch("backend.store.urllib.request.urlopen", return_value=io.BytesIO(response.encode())):
            self.assertEqual(lookup_store_status(EXTENSION_ID).status, "unavailable_or_removed")

    def test_listing_title_decodes_entities(self) -> None:
        page = b'<meta content="Research &amp; Reading - Chrome Web Store" property="og:title">'
        with patch("backend.reputation.urllib.request.urlopen", return_value=io.BytesIO(page)):
            result = _scrape_cws_page(EXTENSION_ID)
        self.assertEqual(result.listing_name, "Research & Reading")


class ScanRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        context = ExitStack()
        self.addCleanup(context.close)
        self.root = Path(context.enter_context(tempfile.TemporaryDirectory()))
        self.database = Database(self.root / "test.sqlite")
        context.enter_context(patch("backend.service.database", self.database))
        context.enter_context(patch("backend.store.lookup_store_status", return_value=StoreLookupResult("listed", "", "")))
        context.enter_context(patch(
            "backend.reputation.fetch_reputation",
            return_value=ReputationResult(EXTENSION_ID, lookup_status="success", listing_name="Web Store Title"),
        ))
        context.enter_context(patch("backend.delta_cache.delta_cache.check_and_record", return_value=None))
        context.enter_context(patch("backend.intel_burst.burst_check_domains_sync", return_value=IntelBurstReport()))
        self.scan_service = ScanService(self.root / "reports")

    def make_package(self) -> CrxDownloadResult:
        package = self.root / "package"
        locales = package / "_locales" / "en_GB"
        locales.mkdir(parents=True)
        (locales / "messages.json").write_text(
            json.dumps({"displayName": {"message": "Exact Extension Name"}, "description": {"message": "Read articles"}}),
            encoding="utf-8",
        )
        manifest = {
            "name": "__MSG_DISPLAYNAME__", "description": "__MSG_description__",
            "default_locale": "en_GB", "version": "2.0", "manifest_version": 2,
            "permissions": ["tabs", "<all_urls>"],
        }
        return CrxDownloadResult(EXTENSION_ID, True, package, manifest)

    def test_store_scan_resolves_localized_name_and_mv2_host_permissions(self) -> None:
        package = self.make_package()
        with patch("backend.crx_analyzer.download_and_extract", return_value=package):
            summary = self.scan_service.create_single_extension_scan(EXTENSION_ID)
        record = self.scan_service.get_scan(summary["scanId"])
        finding = record.findings[0]
        self.assertEqual(finding.name, "Exact Extension Name")
        self.assertEqual(finding.description, "Read articles")
        self.assertEqual(finding.permissions, ["tabs"])
        self.assertEqual(finding.host_permissions, ["<all_urls>"])
        self.assertEqual(finding.analysis_coverage, "source_sampled")
        self.assertFalse(package.extract_dir.exists())

    def test_companion_name_and_version_survive_a_store_version_mismatch(self) -> None:
        package = self.make_package()
        extension = {"id": EXTENSION_ID, "name": "Name displayed by Chrome", "version": "1.0", "permissions": ["tabs"]}
        with patch("backend.crx_analyzer.download_and_extract", return_value=package), patch("backend.scanner.analyze_codebase") as analyzer:
            finding = self.scan_service.create_online_scan([extension]).findings[0]
        analyzer.assert_not_called()
        self.assertEqual((finding.name, finding.version), ("Name displayed by Chrome", "1.0"))
        self.assertEqual(finding.analysis_coverage, "metadata_only")
        self.assertEqual(finding.verdict, "unknown")
        self.assertFalse(package.extract_dir.exists())

    def test_failed_source_download_uses_listing_title_and_ai_is_advisory(self) -> None:
        with patch("backend.crx_analyzer.download_and_extract", return_value=CrxDownloadResult(EXTENSION_ID, False)), patch(
            "backend.service.maybe_enrich_with_ai"
        ) as summarize:
            self.scan_service.create_single_extension_scan(EXTENSION_ID, enable_ai=False)
            before = summarize.call_args.args[0][0]
            ai_config = {"provider": "openai", "api_key": "test-key"}
            self.scan_service.create_single_extension_scan(EXTENSION_ID, enable_ai=True, ai_config=ai_config)
            after = summarize.call_args.args[0][0]
        self.assertEqual(after.name, "Web Store Title")
        self.assertEqual((after.verdict, after.anomaly_score), (before.verdict, before.anomaly_score))
        self.assertEqual(summarize.call_args.kwargs["ai_config"], ai_config)

    def test_ai_summary_receives_coverage_and_evidence(self) -> None:
        with patch("backend.crx_analyzer.download_and_extract", return_value=CrxDownloadResult(EXTENSION_ID, False)):
            finding = self.scan_service.create_online_scan([{"id": EXTENSION_ID}]).findings[0]
        completion = Mock(return_value=SimpleNamespace(choices=[
            SimpleNamespace(message=SimpleNamespace(content="Source is unavailable. Review its browser access."))
        ]))
        client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=completion)), close=Mock())
        with patch("backend.ai._make_client", return_value=(client, "test-model")):
            self.assertIn("Source is unavailable", build_ai_summary(finding))
        messages = completion.call_args.kwargs["messages"]
        self.assertIn("Preserve the scanner verdict", messages[0]["content"])
        self.assertIn('"analysisCoverage": "metadata_only"', messages[1]["content"])

    def test_local_scan_uses_newest_numeric_version_and_localized_title(self) -> None:
        profile = self.root / "Google" / "Chrome" / "User Data" / "Default" / "Extensions" / EXTENSION_ID
        for version in ("9.2", "10.0"):
            folder = profile / f"{version}_0"
            locales = folder / "_locales" / "en"
            locales.mkdir(parents=True)
            (locales / "messages.json").write_text(json.dumps({"title": {"message": f"Reader {version}"}}), encoding="utf-8")
            (folder / "manifest.json").write_text(
                json.dumps({"version": version, "name": "__MSG_title__", "default_locale": "en", "manifest_version": 3}),
                encoding="utf-8",
            )
        with patch.dict("os.environ", {"LOCALAPPDATA": str(self.root)}):
            finding = self.scan_service.create_local_scan().findings[0]
        self.assertEqual((finding.name, finding.version), ("Reader 10.0", "10.0"))

    def test_csv_treats_extension_names_as_text_and_includes_coverage(self) -> None:
        record = self.scan_service.create_online_scan([{"id": EXTENSION_ID, "name": "+Plus", "installType": "development"}])
        report = write_csv_report(record, self.root / "report.csv")
        with report.open(encoding="utf-8", newline="") as csv_file:
            row = next(DictReader(csv_file))
        self.assertEqual(row["name"], "'+Plus")
        self.assertEqual(row["analysis_coverage"], "metadata_only")

    def test_watchlist_retains_source_snapshot_across_an_unavailable_check(self) -> None:
        package = self.make_package()
        (package.extract_dir / "background.js").write_text(
            "const docs = 'https://sample.example/help'; const version = '1.2.3.4';", encoding="utf-8",
        )
        with patch("backend.crx_analyzer.download_and_extract", return_value=package):
            finding = self.scan_service.create_online_scan([{"id": EXTENSION_ID}]).findings[0]
        self.assertEqual(finding.referenced_domains, ["sample.example"])
        self.assertEqual(finding.domain_intel, [])
        unavailable = replace(
            finding, analysis_coverage="metadata_only", version="unknown", verdict="unknown",
            permissions=[], host_permissions=[], referenced_domains=[],
        )
        updated = replace(
            finding, version="3.0", referenced_domains=["sample.example", "another.example"],
            suspicious_signals=[SuspiciousSignal("obfuscation_or_eval", "Obfuscation", 15, "Code markers")],
        )

        with patch.object(self.scan_service, "_scan_single_finding", side_effect=[finding, unavailable, finding, updated]) as scan:
            self.assertEqual(self.scan_service.watchlist_add(EXTENSION_ID)["status"], "added")
            self.assertEqual(self.scan_service.watchlist_add(EXTENSION_ID)["status"], "already_watching")
            self.assertEqual(scan.call_count, 1)
            partial = self.scan_service.watchlist_check(EXTENSION_ID)
            self.assertEqual(partial["status"], "source_unavailable")
            self.assertEqual(partial["newAlerts"], [])
            entry = self.scan_service.watchlist_all()[0]
            self.assertEqual(entry["lastCheckStatus"], "source_unavailable")
            self.assertEqual((entry["lastVersion"], entry["lastVerdict"]), (finding.version, finding.verdict))
            self.assertEqual(self.database.watchlist_get_baseline(EXTENSION_ID)["domains"], ["sample.example"])
            self.assertEqual(self.scan_service.watchlist_check(EXTENSION_ID)["newAlerts"], [])

            alerts = self.scan_service.watchlist_check(EXTENSION_ID)["newAlerts"]
            self.assertEqual({alert["type"] for alert in alerts}, {
                "version_change", "new_domains", "obfuscation_introduced",
            })
            self.assertIn("New domain references in sampled code", next(
                alert["message"] for alert in alerts if alert["type"] == "new_domains"
            ))
        self.scan_service.watchlist_remove(EXTENSION_ID)
        self.assertIsNone(self.database.watchlist_get_baseline(EXTENSION_ID))

    def test_installed_scan_reports_completed_inventory_items(self) -> None:
        update = Mock()
        self.scan_service.create_online_scan([
            {"id": extension_id, "installType": "development"}
            for extension_id in (EXTENSION_ID, "b" * 32)
        ], on_progress=update)
        self.assertEqual([call.args[0] for call in update.call_args_list], [1, 2])

    def test_slow_package_does_not_block_progress_for_other_extensions(self) -> None:
        second_id = "b" * 32
        first_progress = threading.Event()
        slow_released_by_progress: list[bool] = []

        def download(extension_id: str) -> CrxDownloadResult:
            if extension_id == EXTENSION_ID:
                slow_released_by_progress.append(first_progress.wait(timeout=3))
            return CrxDownloadResult(extension_id, False)

        with patch("backend.crx_analyzer.download_and_extract", side_effect=download), patch(
            "backend.store.lookup_store_status"
        ) as fallback_lookup:
            scan = self.scan_service.create_online_scan(
                [{"id": EXTENSION_ID}, {"id": second_id}],
                on_progress=lambda count: first_progress.set(),
            )
        self.assertEqual(slow_released_by_progress, [True])
        self.assertEqual({finding.id for finding in scan.findings}, {EXTENSION_ID, second_id})
        fallback_lookup.assert_not_called()


class InstalledScanApiTests(unittest.TestCase):
    def test_installed_scan_is_unlisted_and_retrievable_by_id(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            with patch("backend.service.database", Database(root / "test.sqlite")):
                scan_service = ScanService(root / "reports")
                with patch(
                    "backend.store.lookup_store_status", return_value=StoreLookupResult("lookup_failed", "", "")
                ), patch("backend.reputation.fetch_reputation", return_value=ReputationResult(EXTENSION_ID)), TestClient(
                    create_app(app.state.settings, scan_service)
                ) as client:
                    started = client.post("/api/scans/installed", json={"extensions": [{
                        "id": EXTENSION_ID, "name": "Local Notes", "version": "1.0", "installType": "development",
                    }]})
                    self.assertEqual(started.status_code, 202)
                    scan_id = started.json()["scanId"]
                    self.assertEqual((started.json()["processed"], started.json()["total"]), (0, 1))
                    deadline = time.monotonic() + 5
                    while True:
                        completed = client.get(f"/api/scans/installed/{scan_id}").json()
                        if completed["status"] not in {"queued", "running"} or time.monotonic() >= deadline:
                            break
                        time.sleep(0.02)
                    self.assertEqual((completed["status"], completed["processed"], completed["total"]), ("completed", 1, 1))
                    self.assertEqual(client.get("/api/scans").json(), [])
                    self.assertEqual(client.get(f"/api/scans/{scan_id}").json()["extensions"][0]["name"], "Local Notes")

    def test_remote_backend_file_scan_is_forbidden(self) -> None:
        with patch.dict("os.environ", {"MANIFESTGUARD_ENABLE_LOCAL_SCAN": "1"}):
            result = TestClient(app, base_url="https://example.com").post("/api/scans/local", json={})
        self.assertEqual(result.status_code, 403)

    def test_cross_origin_watchlist_delete_is_allowed(self) -> None:
        response = TestClient(app).options("/api/watchlist/" + EXTENSION_ID, headers={
            "Origin": "http://localhost:5173", "Access-Control-Request-Method": "DELETE",
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn("DELETE", response.headers["access-control-allow-methods"])


class WatchlistMigrationTests(unittest.TestCase):
    def test_upgrade_preserves_legacy_entries_and_refreshes_legacy_baselines(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "legacy.sqlite"
            conn = sqlite3.connect(path)
            try:
                conn.executescript("""
                    CREATE TABLE watchlist (
                        extension_id TEXT PRIMARY KEY, name TEXT NOT NULL, added_at TEXT NOT NULL,
                        last_version TEXT, last_checked TEXT, last_verdict TEXT, alerts_json TEXT
                    );
                    CREATE TABLE watchlist_baseline (
                        extension_id TEXT PRIMARY KEY, permissions_json TEXT, domains_json TEXT,
                        has_obfuscation INTEGER, updated_at TEXT
                    );
                """)
                conn.execute("INSERT INTO watchlist VALUES (?, 'Reader', '2026-12-01', '1.0', NULL, 'trusted', '[]')", (EXTENSION_ID,))
                conn.execute("INSERT INTO watchlist_baseline VALUES (?, '[]', '[]', 0, '2026-12-01')", (EXTENSION_ID,))
                conn.commit()
            finally:
                conn.close()

            database = Database(path)
            self.assertEqual(database.watchlist_all()[0]["lastVersion"], "1.0")
            self.assertIsNone(database.watchlist_get_baseline(EXTENSION_ID))
            baseline = {"permissions": ["storage"], "domains": [], "has_obfuscation": False}
            database.watchlist_update(EXTENSION_ID, "1.0", "trusted", [], baseline=baseline)
            self.assertEqual(database.watchlist_get_baseline(EXTENSION_ID), baseline)


class AIProviderTests(unittest.IsolatedAsyncioTestCase):
    async def test_custom_endpoint_must_be_configured_on_the_backend(self) -> None:
        with patch.dict("os.environ", {"MANIFESTGUARD_AI_ALLOWED_BASE_URLS": ""}), patch("backend.ai.OpenAI") as client:
            response = await test_ai_connection({
                "provider": "custom", "base_url": "https://example.com/v1", "api_key": "test-key", "model": "test-model",
            })
        self.assertFalse(response["success"])
        client.assert_not_called()

    async def test_gemini_catalog_uses_request_key_and_filters_non_chat_models(self) -> None:
        def provider(request: httpx.Request) -> httpx.Response:
            self.assertEqual(request.url.path, "/v1beta/models")
            self.assertEqual(request.headers["x-goog-api-key"], "user-key")
            self.assertNotIn("user-key", str(request.url))
            return httpx.Response(200, json={"models": [
                {"name": "models/gemini-3.5-flash-lite", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/gemini-flash-tts", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/gemini-embedding", "supportedGenerationMethods": ["embedContent"]},
            ]})

        client = httpx.AsyncClient(transport=httpx.MockTransport(provider))
        with patch("backend.ai.httpx.AsyncClient", return_value=client):
            result = await discover_ai_models({"provider": "gemini", "api_key": "user-key"})
        self.assertEqual(result["models"], ["gemini-3.5-flash-lite"])

    async def test_discovery_rejects_unapproved_endpoint_and_never_uses_server_key(self) -> None:
        with patch.dict("os.environ", {"MANIFESTGUARD_AI_ALLOWED_BASE_URLS": "", "GROQ_API_KEY": "server-key"}), patch(
            "backend.ai.httpx.AsyncClient"
        ) as client:
            for config in (
                {"provider": "openai"},
                {"provider": "custom", "api_key": "user-key", "base_url": "https://example.com/v1"},
                {"provider": "cloudflare", "api_key": "user-key", "account_id": "invalid"},
            ):
                self.assertEqual((await discover_ai_models(config))["models"], [])
        client.assert_not_called()

    async def test_connection_test_sends_modern_openai_parameters_and_requires_text(self) -> None:
        reply = SimpleNamespace(content="Connection successful")
        completion = Mock(return_value=SimpleNamespace(choices=[SimpleNamespace(message=reply)]))
        client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=completion)), close=Mock())
        config = {"provider": "openai", "api_key": "user-key"}
        with patch("backend.ai._make_client", return_value=(client, "gpt-5.4-mini")):
            self.assertTrue((await test_ai_connection(config))["success"])
            reply.content = ""
            self.assertFalse((await test_ai_connection(config))["success"])
        self.assertEqual(completion.call_args.kwargs["max_completion_tokens"], 512)
        self.assertNotIn("temperature", completion.call_args.kwargs)
        self.assertEqual(client.close.call_count, 2)


if __name__ == "__main__":
    unittest.main()
