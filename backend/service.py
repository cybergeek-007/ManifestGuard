"""Orchestrate store, browser inventory, and local extension scans."""
from __future__ import annotations

import json
import logging
import os
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from backend.ai import maybe_enrich_with_ai
from backend.config import data_directory
from backend.database import Database, WatchBaseline, database
from backend.models import (
    ExtensionFinding,
    ProfileInstall,
    ScanOptions,
    ScanRecord,
    SuspiciousSignal,
)
from backend.reports import (
    write_csv_report,
    write_html_report,
    write_json_report,
    write_pdf_report,
)

log = logging.getLogger(__name__)
_ONLINE_SCAN_WORKERS = 4


class ScanService:
    def __init__(self, data_dir: Path | None = None, scan_database: Database | None = None) -> None:
        self.data_dir = data_dir or data_directory()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.database = scan_database or database
        self._watchlist_lock = threading.Lock()
        self._fingerprint_lock = threading.Lock()
        self._analysis_slots = threading.BoundedSemaphore(_ONLINE_SCAN_WORKERS)
        self.database.migrate_legacy_reports(self.data_dir)

    def _persist_scan(self, record: ScanRecord) -> None:
        """Persist the report before returning its ID."""
        payload = {
            "scan": record.to_summary_dict(),
            "extensions": [finding.to_detail_dict() for finding in record.findings],
        }
        self.database.save_scan(
            scan_id=record.scan_id,
            created_at=record.created_at.isoformat(),
            status=record.status,
            source=record.source,
            payload=payload,
        )

    # ── Online scan (sole entry point) ────────────────────────

    def create_online_scan(
        self,
        extensions_data: list[dict[str, Any]],
        active_urls: list[str] | None = None,
        enable_ai: bool = False,
        ai_config: dict[str, str] | None = None,
        *,
        source: str = "online_scan",
        scan_id: str | None = None,
        on_progress: Callable[[int], None] | None = None,
    ) -> ScanRecord:
        """Create a scan from companion extension metadata.

        For each extension:
        1. Check threat intel → check CWS status → fetch reputation
        2. Download CRX from Google → extract → analyze source code (always on)
        3. Run collusion analysis across all extensions
        4. Run intel burst (VirusTotal/OTX/URLScan) on extracted domains
        5. Check delta cache for supply-chain changes
        6. Score using the v4 engine
        7. Generate recommendations for flagged extensions
        """
        from backend.crx_analyzer import cleanup_extraction, download_and_extract
        from backend.intel import lookup_intel
        from backend.recommendations import get_recommendations
        from backend.reputation import fetch_reputation
        from backend.scanner import (
            analyze_codebase,
            choose_verdict,
            compute_reach_score,
            compute_anomaly_score,
            display_text,
            extract_permissions,
            flatten_host_permissions,
            infer_category,
            resolve_localized_value,
        )
        from backend.store import lookup_store_status

        scan_id = scan_id or uuid.uuid4().hex
        findings: list[ExtensionFinding] = []

        def scan_extension(ext: dict[str, Any]) -> tuple[ExtensionFinding, dict | None]:
            with self._analysis_slots:
                return analyze_extension(ext)

        def analyze_extension(ext: dict[str, Any]) -> tuple[ExtensionFinding, dict | None]:
            analyzed_manifest = None
            ext_id = ext["id"]
            browser_name = display_text(ext.get("name"))
            description = display_text(ext.get("description"))
            installed_version = ext.get("version", "")
            version = installed_version or "unknown"
            permissions = ext.get("permissions", [])
            host_permissions = ext.get("hostPermissions", [])
            enabled = ext.get("enabled", True)
            install_type = ext.get("installType", "normal")
            standard_install = install_type == "normal"

            # 1. Threat intel check
            intel_matches = lookup_intel(ext_id)

            # A successful listing supplies store status and reputation together.
            store_status = "not_applicable"
            reputation_score = -1
            reputation_details = None
            listing_name = ""
            if standard_install:
                try:
                    rep = fetch_reputation(ext_id)
                    if rep.lookup_status == "success":
                        reputation_score = rep.reputation_score
                        reputation_details = rep.to_dict()
                        listing_name = rep.listing_name
                        store_status = "listed"
                except Exception as error:
                    log.debug("Reputation lookup error for %s: %s", ext_id, type(error).__name__)
                if store_status != "listed":
                    store_status = lookup_store_status(ext_id).status

            # 6. Deep source code analysis (always on in v4)
            signals = []
            timeline = []
            clone_matches: list[dict] = []
            manifest_version = 0
            source_reviewed = False
            delta_result = None
            extract_dir = None
            sampled_js = ""
            name = display_text(browser_name, listing_name) or ext_id
            if standard_install:
                try:
                    crx_result = download_and_extract(ext_id)
                    extract_dir = crx_result.extract_dir
                    crx_manifest = crx_result.manifest or {}
                    package_version = crx_manifest.get("version", "unknown")
                    if not crx_result.success or not extract_dir:
                        timeline.append(f"CRX analysis skipped: {crx_result.error}")
                    elif installed_version and installed_version != package_version:
                        timeline.append(
                            f"Source not analyzed: installed version {installed_version} differs "
                            f"from Chrome Web Store version {package_version}."
                        )
                    else:
                        locale = crx_manifest.get("default_locale")
                        package_name = display_text(
                            resolve_localized_value(crx_manifest.get("name") or "", extract_dir, locale),
                            listing_name,
                        )
                        name = browser_name or package_name or ext_id
                        description = display_text(
                            description,
                            resolve_localized_value(crx_manifest.get("description") or "", extract_dir, locale),
                        )
                        version = package_version
                        manifest_version = crx_manifest.get("manifest_version", 0)
                        if not installed_version:
                            permissions = extract_permissions(crx_manifest)
                            host_permissions = flatten_host_permissions(crx_manifest)

                        signals, timeline, _, _ = analyze_codebase(
                            extract_dir, {**crx_manifest, "name": name, "description": description},
                            permissions, host_permissions,
                        )
                        source_reviewed = True
                        analyzed_manifest = crx_manifest
                        # Collect JS content for intel burst.
                        # Hard total budget so a large extension can't exhaust
                        # memory on constrained hosts (e.g. Render free tier,
                        # 512MB) and OOM-kill the worker → 502 Bad Gateway.
                        js_blobs = []
                        total_js_bytes = 0
                        JS_TOTAL_BUDGET = 4 * 1024 * 1024  # 4MB across all files
                        for js_file in extract_dir.rglob("*.js"):
                            try:
                                if js_file.stat().st_size > 1_000_000:
                                    continue
                                content = js_file.read_text(encoding="utf-8", errors="ignore")
                                total_js_bytes += len(content)
                                if total_js_bytes > JS_TOTAL_BUDGET:
                                    break  # enough sampled for intel burst
                                js_blobs.append(content)
                            except Exception:
                                continue
                        sampled_js = "\n".join(js_blobs)

                        # Delta cache check
                        try:
                            from backend.delta_cache import delta_cache, build_js_structure
                            js_structure = build_js_structure(str(extract_dir))
                            delta_result = delta_cache.check_and_record(
                                ext_id, version, b"",  # crx_hash computed internally
                                js_structure
                            )
                        except Exception as e:
                            delta_result = None
                            log.debug("Delta cache error for %s: %s", ext_id, e)

                        # Clone / repackaging detection
                        try:
                            from backend.similarity import (
                                fingerprint_directory, find_clones,
                            )
                            fp = fingerprint_directory(
                                extract_dir, ext_id, version, package_name or ext_id
                            )
                            if fp is not None:
                                with self._fingerprint_lock:
                                    candidates = self.database.load_all_fingerprints(
                                        exclude_extension_id=ext_id
                                    )
                                    clone_hits = find_clones(fp, candidates)
                                    if clone_hits:
                                        clone_matches = [m.to_dict() for m in clone_hits]
                                        top = clone_hits[0]
                                        signals.append(SuspiciousSignal(
                                            code="repackaged_clone",
                                            title="Possible Repackaged Clone",
                                            severity=20,
                                            detail=(
                                                "Code is a near-duplicate of another "
                                                f"listing: {top.detail}. Repackaged clones "
                                                "of popular extensions are a common malware "
                                                "delivery vector."
                                            ),
                                            evidence=[m.detail for m in clone_hits[:3]],
                                        ))
                                        timeline.append(
                                            f"Clone check: {top.detail}"
                                        )
                                    # Record our own fingerprint for future comparisons
                                    rec = fp.to_record()
                                    self.database.save_fingerprint(
                                        extension_id=rec["extension_id"],
                                        version=rec["version"],
                                        name=rec["name"],
                                        simhash=rec["simhash"],
                                        file_hashes=rec["file_hashes"],
                                        js_file_count=rec["js_file_count"],
                                        total_js_bytes=rec["total_js_bytes"],
                                    )
                        except Exception as e:
                            log.debug("Clone detection error for %s: %s", ext_id, e)

                except Exception as e:
                    log.debug("Source analysis error for %s: %s", ext_id, e)
                    timeline.append(f"CRX analysis error: {str(e)[:100]}")
                finally:
                    cleanup_extraction(extract_dir)
            else:
                timeline.append("Source not analyzed: this installation is outside the standard Chrome Web Store flow.")

            if not timeline:
                timeline.append("Online scan — metadata analysis only.")

            category = infer_category(name, description, permissions)
            reach_score = compute_reach_score(permissions, host_permissions)
            confirmed_intel_count = sum(match.confidence == "high" for match in intel_matches) if standard_install else 0

            # Intel burst: check extracted domains against threat intel APIs
            domain_intel_results = []
            anomaly_boost = 0
            referenced_domains: list[str] = []
            if sampled_js:
                try:
                    from backend.intel_burst import extract_domains_from_code, burst_check_domains_sync, compute_anomaly_boost
                    referenced_domains = sorted(extract_domains_from_code(sampled_js, include_bare_ips=False))
                    if referenced_domains:
                        intel_report = burst_check_domains_sync(set(referenced_domains), timeout=2.0)
                        domain_intel_results = intel_report.results
                        anomaly_boost = compute_anomaly_boost(intel_report)
                except Exception as e:
                    log.debug("Intel burst error for %s: %s", ext_id, e)

            # Supply-chain delta boost
            if delta_result and delta_result.severity == "critical":
                signals.append(SuspiciousSignal(
                    code="supply_chain_update",
                    title="Silent Supply-Chain Update Detected",
                    severity=25,
                    detail=f"Version {delta_result.new_version} has suspicious structural changes compared to {delta_result.old_version}: "
                           + "; ".join(delta_result.structural_changes[:3]),
                    evidence=delta_result.structural_changes[:5],
                ))
                timeline.append(f"Supply-chain risk: {delta_result.risk_assessment}")

            anomaly_score = min(
                compute_anomaly_score(signals, confirmed_intel_count, store_status) + anomaly_boost, 100
            )

            # 8. Verdict (v4: new ladder)
            verdict, sub_verdict = choose_verdict(
                reach_score, anomaly_score, confirmed_intel_count,
                store_status, extension_id=ext_id, reputation_score=reputation_score,
                source_reviewed=source_reviewed,
            )

            # 9. Recommendations for flagged extensions
            recommendations: list[dict] = []
            if verdict in ("suspicious", "moderate_risk", "known_malicious"):
                try:
                    recs = get_recommendations(name, description, category)
                    recommendations = [r.to_dict() for r in recs]
                except Exception:
                    pass

            # Build finding
            from backend.models import DomainIntelResult as DomainIntelResultModel
            finding = ExtensionFinding(
                id=ext_id,
                name=name,
                version=version,
                description=description,
                manifest_version=manifest_version,
                permissions=permissions,
                optional_permissions=[],
                host_permissions=host_permissions,
                optional_host_permissions=[],
                content_script_matches=[],
                profiles=[
                    ProfileInstall(
                        profile_id="online",
                        profile_name="Browser Scan",
                        browser_channel="online",
                        browser_family="chromium",
                        enabled_state="enabled" if enabled else "disabled",
                        install_source=install_type,
                        version=version,
                        manifest_path="",
                    )
                ],
                reach_score=reach_score,
                anomaly_score=anomaly_score,
                verdict=verdict,
                sub_verdict=sub_verdict,
                analysis_coverage="source_sampled" if source_reviewed else "metadata_only",
                referenced_domains=referenced_domains,
                store_status=store_status,
                suspicious_signals=signals,
                intel_matches=intel_matches,
                evidence_timeline=timeline,
                homepage_url=ext.get("homepageUrl"),
                category=category,
                reputation_score=reputation_score,
                reputation_details=reputation_details,
                adjusted_anomaly_score=anomaly_score,
                recommendations=recommendations,
                domain_intel=[
                    DomainIntelResultModel(
                        domain=r.domain, source=r.source,
                        is_malicious=r.is_malicious, confidence=r.confidence,
                        detail=r.detail, last_checked=r.last_checked,
                    ) for r in domain_intel_results
                ] if domain_intel_results else [],
                version_delta=delta_result,
                clone_matches=clone_matches,
            )
            return finding, analyzed_manifest

        all_manifests: dict[str, dict] = {}

        def add_finding(result: tuple[ExtensionFinding, dict | None]) -> None:
            finding, manifest = result
            findings.append(finding)
            if manifest is not None:
                all_manifests[finding.id] = manifest
            if on_progress is not None:
                on_progress(len(findings))

        if len(extensions_data) == 1:
            add_finding(scan_extension(extensions_data[0]))
        elif extensions_data:
            with ThreadPoolExecutor(max_workers=_ONLINE_SCAN_WORKERS) as pool:
                futures = [pool.submit(scan_extension, ext) for ext in extensions_data]
                for future in as_completed(futures):
                    add_finding(future.result())

        # ── Cross-extension collusion analysis ────────────────
        try:
            from backend.collusion import analyze_collusion
            collusion_report = analyze_collusion(extensions_data, all_manifests)
            # Attach collusion edges to affected findings
            for finding in findings:
                finding.collusion_edges = [
                    edge for edge in collusion_report.edges
                    if edge.source_id == finding.id or edge.target_id == finding.id
                ]
        except Exception as e:
            log.debug("Collusion analysis error: %s", e)

        # Enrich with AI if requested
        maybe_enrich_with_ai(findings, enable_ai, ai_config=ai_config)

        # Sort by risk
        findings.sort(
            key=lambda f: (
                f.verdict != "known_malicious",
                -f.anomaly_score,
                -f.reach_score,
                f.name.lower(),
                f.id,
            )
        )

        record = ScanRecord(
            scan_id=scan_id,
            created_at=datetime.now(timezone.utc),
            status="completed",
            source=source,
            options=ScanOptions(enable_live_checks=True, enable_ai=enable_ai),
            findings=findings,
            report_dir=self.data_dir / scan_id,
        )
        self._persist_scan(record)
        return record

    # ── Local OS scan (Windows only) ──────────────────────────

    def create_local_scan(self, enable_ai: bool = False, ai_config: dict[str, str] | None = None) -> ScanRecord:
        """Fast local scan: reads extension files directly from disk.

        Key optimisations vs. the online pipeline:
        - Reads the already-extracted manifest / JS directly (no CRX download).
        - Runs each extension in a ThreadPoolExecutor (8 workers).
        - Skips intel burst (URLScan/OTX/VT) to keep latency low.
        - Hard cap of 50 extensions to prevent runaway scans.
        """
        from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as FuturesTimeout

        from backend.intel import lookup_intel
        from backend.models import ExtensionFinding, ProfileInstall, ScanOptions, SuspiciousSignal
        from backend.reputation import fetch_reputation
        from backend.scanner import (
            analyze_codebase,
            choose_verdict,
            compute_anomaly_score,
            compute_reach_score,
            display_text,
            extract_permissions,
            flatten_host_permissions,
            infer_category,
            resolve_localized_value,
            version_key,
        )
        from backend.store import lookup_store_status

        local_app_data = os.environ.get("LOCALAPPDATA")
        if not local_app_data:
            raise ValueError("LOCALAPPDATA not found. This feature only works on Windows.")

        chrome_user_data = Path(local_app_data) / "Google" / "Chrome" / "User Data"
        if not chrome_user_data.exists():
            raise ValueError("Chrome User Data not found. Make sure Chrome is installed.")

        # ── 1. Discover local extensions ─────────────────────
        ext_dirs: dict[str, Path] = {}  # id -> version dir (deduplicated)
        profiles = ["Default"] + [d.name for d in chrome_user_data.glob("Profile *") if d.is_dir()]

        for profile in profiles:
            ext_base = chrome_user_data / profile / "Extensions"
            if not ext_base.is_dir() or not ext_base.resolve().is_relative_to(chrome_user_data.resolve()):
                continue
            for ext_id_path in ext_base.iterdir():
                if not ext_id_path.is_dir() or ext_id_path.is_symlink() or not ext_id_path.resolve().is_relative_to(ext_base.resolve()):
                    continue
                if len(ext_id_path.name) != 32 or any(c not in "abcdefghijklmnop" for c in ext_id_path.name):
                    continue
                if ext_id_path.name in ext_dirs:
                    continue  # already have this extension from another profile
                versions = [
                    d for d in ext_id_path.iterdir()
                    if d.is_dir() and not d.is_symlink() and d.resolve().is_relative_to(ext_id_path.resolve())
                    and (d / "manifest.json").is_file() and not (d / "manifest.json").is_symlink()
                ]
                if not versions:
                    continue
                latest = max(versions, key=lambda path: version_key(path.name.split("_", 1)[0]))
                ext_dirs[ext_id_path.name] = latest

        if not ext_dirs:
            raise ValueError("No installed Chrome extensions found on this machine.")

        # Cap at 50 to keep scan time reasonable
        MAX_EXTENSIONS = 50
        all_ids = list(ext_dirs.keys())[:MAX_EXTENSIONS]
        log.info("Local scan: found %d extensions (capped at %d)", len(ext_dirs), MAX_EXTENSIONS)

        # ── 2. Per-extension worker ────────────────────────────
        def scan_one(ext_id: str) -> ExtensionFinding | None:
            version_dir = ext_dirs[ext_id]
            try:
                manifest = json.loads((version_dir / "manifest.json").read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                return None

            locale = manifest.get("default_locale")
            name = display_text(resolve_localized_value(manifest.get("name"), version_dir, locale))
            version = manifest.get("version", "unknown")
            description = display_text(resolve_localized_value(manifest.get("description"), version_dir, locale))
            permissions = extract_permissions(manifest)
            host_permissions = flatten_host_permissions(manifest)

            # Skip Chrome internal extensions
            if name in ("Chrome", "Chromium") or ext_id.startswith("nmmhkkegcc"):
                return None

            # Fast checks (no network)
            intel_matches = lookup_intel(ext_id)
            store_status = lookup_store_status(ext_id).status
            reach_score = compute_reach_score(permissions, host_permissions)

            # Reputation (network — fast, uses cache)
            reputation_score = -1
            reputation_details = None
            try:
                rep = fetch_reputation(ext_id)
                if rep.lookup_status == "success":
                    reputation_score = rep.reputation_score
                    reputation_details = rep.to_dict()
                    name = name or display_text(rep.listing_name)
                    store_status = "listed"
            except Exception:
                pass

            name = name or ext_id
            category = infer_category(name, description, permissions)
            signals: list[SuspiciousSignal] = []
            timeline: list[str] = ["Local scan — reading extension files from disk."]
            source_reviewed = False
            try:
                signals, timeline_extra, _, _ = analyze_codebase(
                    version_dir, {**manifest, "name": name, "description": description}, permissions, host_permissions
                )
                timeline += timeline_extra
                source_reviewed = True
            except Exception as e:
                timeline.append(f"Code analysis error: {str(e)[:80]}")

            # Anomaly score
            confirmed_intel_count = sum(match.confidence == "high" for match in intel_matches)
            anomaly_score = compute_anomaly_score(signals, confirmed_intel_count, store_status)

            verdict, sub_verdict = choose_verdict(
                reach_score, anomaly_score, confirmed_intel_count,
                store_status, extension_id=ext_id, reputation_score=reputation_score,
                source_reviewed=source_reviewed,
            )

            # Recommendations for flagged extensions
            recommendations: list[dict] = []
            if verdict in ("suspicious", "moderate_risk", "known_malicious"):
                try:
                    from backend.recommendations import get_recommendations
                    recs = get_recommendations(name, description, category)
                    recommendations = [r.to_dict() for r in recs]
                except Exception:
                    pass

            return ExtensionFinding(
                id=ext_id,
                name=name,
                version=version,
                description=description,
                manifest_version=manifest.get("manifest_version", 2),
                permissions=permissions,
                optional_permissions=[],
                host_permissions=host_permissions,
                optional_host_permissions=[],
                content_script_matches=[],
                profiles=[
                    ProfileInstall(
                        profile_id="local",
                        profile_name="Local Chrome",
                        browser_channel="stable",
                        browser_family="chromium",
                        enabled_state="enabled",
                        install_source="local",
                        version=version,
                        manifest_path=str(version_dir / "manifest.json"),
                    )
                ],
                reach_score=reach_score,
                anomaly_score=anomaly_score,
                verdict=verdict,
                sub_verdict=sub_verdict,
                analysis_coverage="source_sampled" if source_reviewed else "metadata_only",
                store_status=store_status,
                suspicious_signals=signals,
                intel_matches=intel_matches,
                evidence_timeline=timeline,
                homepage_url=manifest.get("homepage_url", ""),
                category=category,
                reputation_score=reputation_score,
                reputation_details=reputation_details,
                adjusted_anomaly_score=anomaly_score,
                recommendations=recommendations,
                domain_intel=[],
                version_delta=None,
                intent_classification=None,
                attack_simulation=None,
                deobfuscated_payload=None,
            )

        # ── 3. Run in parallel ─────────────────────────────────
        findings: list[ExtensionFinding] = []
        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = {pool.submit(scan_one, eid): eid for eid in all_ids}
            for future in as_completed(futures):
                try:
                    result = future.result(timeout=30)
                    if result is not None:
                        findings.append(result)
                except FuturesTimeout:
                    log.warning("Extension %s timed out during local scan", futures[future])
                except Exception as e:
                    log.warning("Extension %s failed: %s", futures[future], e)

        if not findings:
            raise ValueError("No extensions could be analyzed.")

        # Sort by risk
        findings.sort(key=lambda f: (
            f.verdict != "known_malicious",
            -f.anomaly_score,
            -f.reach_score,
            f.name.lower(),
        ))

        # AI enrichment (generate summaries if enabled)
        maybe_enrich_with_ai(findings, enable_ai, ai_config=ai_config)

        # ── 4. Save and return ─────────────────────────────────
        scan_id = uuid.uuid4().hex  # Full 32 hex chars for enumeration resistance
        record = ScanRecord(
            scan_id=scan_id,
            created_at=datetime.now(timezone.utc),
            status="completed",
            source="local_scan",
            options=ScanOptions(enable_live_checks=True, enable_ai=enable_ai),
            findings=findings,
            report_dir=self.data_dir / scan_id,
        )
        self._persist_scan(record)
        log.info("Local scan complete: %d extensions in scan %s", len(findings), scan_id)
        return record


    # ── Single extension scan ─────────────────────────────

    def create_single_extension_scan(
        self,
        extension_id: str,
        enable_ai: bool = False,
        ai_config: dict[str, str] | None = None,
    ) -> dict:
        """Scan a single extension by Chrome Web Store ID.

        Validates the ID format, constructs a minimal extension dict, and
        delegates to create_online_scan() which handles CRX download,
        manifest extraction, and the full analysis pipeline.
        """
        import re

        # Validate extension ID format: 32 lowercase a-p characters
        if not re.fullmatch(r"[a-p]{32}", extension_id):
            return {"error": "Invalid extension ID format. Must be 32 lowercase a-p characters."}

        ext_data = {
            "id": extension_id,
            "name": "Unknown",  # Will be updated during CRX analysis
            "version": "",
            "description": "",
            "permissions": [],
            "hostPermissions": [],
            "enabled": True,
            "installType": "normal",
        }

        record = self.create_online_scan(
            [ext_data],
            active_urls=[],
            enable_ai=enable_ai,
            ai_config=ai_config,
            source="store_scan",
        )
        return record.to_summary_dict()

    # ── Read operations ───────────────────────────────────

    def list_scan_summaries(self, source: str, limit: int) -> list[dict]:
        return self.database.list_scan_summaries(source, limit)

    def get_scan(self, scan_id: str) -> ScanRecord | None:
        raw = self.database.load_scan(scan_id)
        if raw is None:
            return None
        payload = {**raw["scan"], "extensions": raw.get("extensions", [])} if "scan" in raw else raw
        return ScanRecord.from_dict(payload, self.data_dir / scan_id)

    def get_extension(self, scan_id: str, extension_id: str) -> ExtensionFinding | None:
        scan = self.get_scan(scan_id)
        if not scan:
            return None
        for finding in scan.findings:
            if finding.id == extension_id:
                return finding
        return None

    def export_report(self, scan_id: str, format_name: str, directory: Path) -> Path | None:
        scan = self.get_scan(scan_id)
        if not scan:
            return None

        format_name = format_name.lower()
        destination = directory / f"{scan_id}.{format_name}"
        if format_name == "csv":
            return write_csv_report(scan, destination)
        if format_name == "json":
            return write_json_report(scan, destination)
        if format_name == "html":
            return write_html_report(scan, destination)
        if format_name == "pdf":
            return write_pdf_report(scan, destination)
        raise ValueError("Unsupported report format")

    # ── Watchlist / continuous monitoring ─────────────────

    def watchlist_add(self, extension_id: str) -> dict:
        """Add an extension to the monitoring watchlist.

        Runs an initial scan to capture a baseline (version, verdict,
        permissions, contacted domains) so future re-checks can diff
        against it.
        """
        entry = self._watchlist_entry(extension_id)
        if entry is not None:
            return {"status": "already_watching", "extensionId": extension_id, "name": entry["name"]}
        finding = self._scan_single_finding(extension_id)
        if finding is None:
            return {"error": "Could not analyze extension for monitoring"}
        baseline = self._watch_snapshot(finding)
        with self._watchlist_lock:
            added = self.database.watchlist_add(
                extension_id=extension_id,
                name=finding.name,
                version=finding.version if baseline else None,
                verdict=finding.verdict if baseline or finding.verdict == "known_malicious" else None,
                check_status="complete" if baseline else "source_unavailable",
                baseline=baseline,
            )
        return {"status": "added" if added else "already_watching", "extensionId": extension_id, "name": finding.name}

    def watchlist_remove(self, extension_id: str) -> dict:
        with self._watchlist_lock:
            removed = self.database.watchlist_remove(extension_id)
        return {"status": "removed" if removed else "not_found", "extensionId": extension_id}

    def watchlist_all(self) -> list[dict]:
        return self.database.watchlist_all()

    def _watchlist_entry(self, extension_id: str) -> dict | None:
        return next((entry for entry in self.database.watchlist_all() if entry["extensionId"] == extension_id), None)

    def watchlist_check(self, extension_id: str) -> dict:
        """Re-analyze a watched extension and record any behavioral drift."""
        prev = self._watchlist_entry(extension_id)
        if prev is None:
            return {"error": "Extension is not on the watchlist"}

        finding = self._scan_single_finding(extension_id)
        if finding is None:
            return {"error": "Re-scan failed"}

        baseline = self._watch_snapshot(finding)
        status = "complete" if baseline else "source_unavailable"
        with self._watchlist_lock:
            current = self._watchlist_entry(extension_id)
            if current is None or prev["addedAt"] != current["addedAt"]:
                return {"error": "Watchlist entry changed during the check"}
            if prev["lastChecked"] != current["lastChecked"]:
                return {"extensionId": extension_id, "status": "superseded", "newAlerts": []}

            alerts = self._diff_watch_state(prev, finding, baseline)
            self.database.watchlist_update(
                extension_id=extension_id,
                version=finding.version if baseline else None,
                verdict=finding.verdict if baseline or finding.verdict == "known_malicious" else None,
                new_alerts=alerts,
                check_status=status,
                baseline=baseline,
                name=finding.name if finding.name != extension_id else None,
            )
        return {
            "extensionId": extension_id,
            "name": finding.name,
            "version": finding.version,
            "verdict": finding.verdict,
            "status": status,
            "newAlerts": alerts,
        }

    def watchlist_check_all(self) -> list[dict]:
        results = []
        for entry in self.database.watchlist_all():
            results.append(self.watchlist_check(entry["extensionId"]))
        return results

    def _scan_single_finding(self, extension_id: str) -> ExtensionFinding | None:
        """Run the full online pipeline for one extension, return its finding."""
        ext_data = {
            "id": extension_id,
            "name": "Unknown",
            "version": "",
            "description": "",
            "permissions": [],
            "hostPermissions": [],
            "enabled": True,
            "installType": "normal",
        }
        record = self.create_online_scan([ext_data], active_urls=[], enable_ai=False)
        return record.findings[0] if record.findings else None

    def _watch_snapshot(self, finding: ExtensionFinding) -> WatchBaseline | None:
        if finding.analysis_coverage != "source_sampled":
            return None
        return {
            "permissions": sorted(set(finding.permissions) | set(finding.host_permissions)),
            "domains": sorted(set(finding.referenced_domains)),
            "has_obfuscation": any(
                signal.code in {"obfuscation_or_eval", "obfuscation", "heavy_obfuscation"}
                for signal in finding.suspicious_signals
            ),
        }

    def _diff_watch_state(
        self, prev: dict, finding: ExtensionFinding, snapshot: WatchBaseline | None,
    ) -> list[dict]:
        """Compare a re-scan to the stored baseline and emit alert dicts."""
        alerts: list[dict] = []
        now = datetime.now(timezone.utc).isoformat()
        baseline = self.database.watchlist_get_baseline(finding.id) if snapshot else None

        # Version change
        prev_version = prev.get("lastVersion")
        if snapshot and prev_version not in {None, "", "unknown"} and finding.version not in {prev_version, "", "unknown"}:
            alerts.append({
                "type": "version_change",
                "severity": "info",
                "message": f"Version changed from v{prev_version} to v{finding.version}",
                "at": now,
            })

        # Verdict escalation (least -> most severe)
        risk_rank = {"moderate_risk": 1, "suspicious": 2, "known_malicious": 3}
        prev_verdict = prev.get("lastVerdict")
        if (snapshot or finding.verdict == "known_malicious") and risk_rank.get(finding.verdict, 0) > risk_rank.get(prev_verdict, 0):
            alerts.append({
                "type": "verdict_escalation",
                "severity": "high",
                "message": f"New elevated verdict: {finding.verdict.replace('_', ' ')}",
                "at": now,
            })

        if baseline and snapshot:
            # New permissions
            new_perms = sorted(
                set(snapshot["permissions"]) - set(baseline["permissions"])
            )
            if new_perms:
                alerts.append({
                    "type": "new_permissions",
                    "severity": "high",
                    "message": "New permissions requested: " + ", ".join(new_perms[:6]),
                    "at": now,
                })
            new_domains = sorted(set(snapshot["domains"]) - set(baseline["domains"]))
            if new_domains:
                alerts.append({
                    "type": "new_domains",
                    "severity": "medium",
                    "message": "New domain references in sampled code: " + ", ".join(new_domains[:6]),
                    "at": now,
                })
            # Obfuscation appeared
            if snapshot["has_obfuscation"] and not baseline["has_obfuscation"]:
                alerts.append({
                    "type": "obfuscation_introduced",
                    "severity": "high",
                    "message": "Code obfuscation newly detected in this version",
                    "at": now,
                })
        return alerts


service = ScanService()
