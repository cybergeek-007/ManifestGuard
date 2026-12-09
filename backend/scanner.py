"""Inspect extension manifests and source files and score the evidence."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from backend.allowlist import is_trusted
from backend.models import SuspiciousSignal

# ── Category inference keywords ──────────────────────────────
CATEGORY_KEYWORDS: dict[str, list[str]] = {
    "password_manager": ["password", "vault", "login", "credential", "autofill", "passkey"],
    "ad_blocker": ["ad block", "adblock", "ad-block", "tracker", "anti-track", "content blocker"],
    "privacy_tool": ["privacy", "vpn", "proxy", "encrypt", "anonymous", "do not track"],
    "developer_tool": ["devtools", "developer tool", "debug", "inspector", "react dev", "vue dev", "redux", "json viewer", "web developer"],
    "security_tool": ["security", "antivirus", "malware", "phishing", "guard", "protect"],
    "productivity": ["grammar", "translate", "todoist", "notion", "evernote", "clipboard", "tab manager"],
    "communication": ["zoom", "slack", "teams", "meet", "chat", "messenger", "discord", "telegram"],
    "shopping": ["coupon", "cashback", "price", "deal", "shopping", "honey", "discount"],
    "accessibility": ["dark mode", "dark reader", "high contrast", "screen reader", "text to speech", "dyslexia"],
    "media": ["youtube", "video", "spotify", "music", "picture in picture", "pip", "volume"],
}

# v4: renamed from POWER_WEIGHTS
REACH_WEIGHTS = {
    "<all_urls>": 40,
    "all_urls": 40,
    "*://*/*": 40,
    "webRequestBlocking": 30,
    "debugger": 30,
    "proxy": 25,
    "cookies": 20,
    "webRequest": 18,
    "declarativeNetRequest": 15,
    "history": 15,
    "management": 15,
    "tabs": 12,
    "activeTab": 10,
    "downloads": 10,
    "clipboardRead": 8,
    "clipboardWrite": 8,
    "scripting": 6,
}
_ALL_SITE_HOSTS = {"<all_urls>", "all_urls", "*://*/*", "http://*/*", "https://*/*"}
_LITERAL_SELECTOR = re.compile(
    r"""\bquerySelector(?:All)?\s*\(\s*(?P<quote>['"])(?P<selector>(?:(?!(?P=quote))[^\r\n]){0,256})(?P=quote)"""
)
_PASSWORD_SELECTOR = re.compile(r"""\[\s*type\s*=\s*['"]?password['"]?\s*\]""", re.IGNORECASE)

NARROW_PURPOSE_KEYWORDS = {
    "theme",
    "dark mode",
    "emoji",
    "wallpaper",
    "new tab",
    "color picker",
    "screenshot",
    "video downloader",
    "refresh",
    "calculator",
    "notes",
}


# ── Helper functions ──────────────────────────────────────

def read_json(path: Path) -> dict | None:
    try:
        import json
        return json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return None


def parse_message_key(value: str) -> str | None:
    m = re.match(r"^__MSG_(\w+)__$", value, re.IGNORECASE)
    return m.group(1) if m else None


def display_text(*values: object) -> str:
    """Pick the first real display value, skipping unresolved Chrome message keys."""
    for value in values:
        if isinstance(value, str):
            value = value.strip()
            if value and value.casefold() != "unknown" and not parse_message_key(value):
                return value
    return ""


def _lookup_message_key(messages: dict, key: str) -> str | None:
    for k, v in messages.items():
        if k.lower() == key.lower():
            if isinstance(v, dict):
                value = v.get("message", v.get("Message"))
                return value if isinstance(value, str) else None
            return None
    return None


def resolve_localized_value(
    value: object,
    manifest_dir: Path,
    default_locale: str | None = None,
) -> str:
    if not isinstance(value, str):
        return ""
    key = parse_message_key(value)
    if not key:
        return value

    locales_dir = manifest_dir / "_locales"
    root = manifest_dir.resolve()
    if not locales_dir.is_dir() or not locales_dir.resolve().is_relative_to(root):
        return value

    candidate_locales = []
    if isinstance(default_locale, str) and re.fullmatch(r"[a-zA-Z0-9_-]+", default_locale):
        candidate_locales.append(default_locale)
    candidate_locales.extend(["en", "en_US", "en_GB"])

    for locale in candidate_locales:
        messages_path = locales_dir / locale / "messages.json"
        if messages_path.is_file() and messages_path.resolve().is_relative_to(root):
            messages = read_json(messages_path)
            if isinstance(messages, dict):
                resolved = _lookup_message_key(messages, key)
                if resolved:
                    return resolved

    # Try any available locale
    for locale_dir in sorted(locales_dir.iterdir()):
        if locale_dir.is_dir():
            messages_path = locale_dir / "messages.json"
            if messages_path.is_file() and messages_path.resolve().is_relative_to(root):
                messages = read_json(messages_path)
                if isinstance(messages, dict):
                    resolved = _lookup_message_key(messages, key)
                    if resolved:
                        return resolved

    return value


def version_key(version: str) -> tuple:
    try:
        return tuple(int(p) for p in version.split("."))
    except (ValueError, AttributeError):
        return (0,)


def flatten_host_permissions(manifest: dict) -> list[str]:
    hosts = list(manifest.get("host_permissions", []))
    hosts.extend(
        value for value in manifest.get("permissions", [])
        if value == "<all_urls>" or "://" in value
    )
    for cs in manifest.get("content_scripts", []):
        hosts.extend(cs.get("matches", []))
    return sorted(set(hosts))


def extract_permissions(manifest: dict, key: str = "permissions") -> list[str]:
    return sorted({
        value for value in manifest.get(key, [])
        if value != "<all_urls>" and "://" not in value
    })


def extract_scripts(manifest: dict) -> list[str]:
    scripts = []
    bg = manifest.get("background", {})
    scripts.extend(bg.get("scripts", []))
    if sw := bg.get("service_worker"):
        scripts.append(sw)
    for cs in manifest.get("content_scripts", []):
        scripts.extend(cs.get("js", []))
    return scripts


# ── Codebase analysis ──────────────────────────────────

def analyze_codebase(package_root: Path, manifest: dict[str, Any], permissions: list[str], host_permissions: list[str]) -> tuple[list[SuspiciousSignal], list[str], str, str]:
    script_paths = []
    for pattern in ("*.js", "*.mjs", "*.cjs", "*.html", "*.json"):
        script_paths.extend(package_root.rglob(pattern))

    signals: list[SuspiciousSignal] = []
    timeline: list[str] = []
    text_blobs: list[str] = []
    scripts: list[str] = []
    remaining_bytes = 8 * 1024 * 1024

    background_files = set()
    bg = manifest.get("background", {})
    background_files.update(bg.get("scripts", []))
    if sw := bg.get("service_worker"):
        background_files.add(sw)
        
    background_snippet = ""
    largest_obfuscated_string = ""

    for path in script_paths[:200]:
        try:
            size = path.stat().st_size
            if path.is_symlink() or not path.resolve().is_relative_to(package_root.resolve()):
                continue
            if size > min(1_000_000, remaining_bytes):
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            remaining_bytes -= size
            
            # Phase 2: capture first 50 lines of background script
            if path.name in background_files and not background_snippet:
                lines = text.splitlines()[:50]
                background_snippet = "\n".join(lines)
                
            # Phase 2: capture largest obfuscated string if obfuscated
            if "_0x" in text:
                for match in re.finditer(r"""['"](_0x[a-f0-9]{4}[^'"\r\n]{0,993})['"]""", text, re.IGNORECASE):
                    value = match[1]
                    if len(value) > len(largest_obfuscated_string):
                        largest_obfuscated_string = value
                        
        except Exception:
            continue
        text_blobs.append(text)
        if path.suffix != ".json":
            scripts.append(text)
        if not remaining_bytes:
            break

    combined = "\n".join(scripts)

    if any(
        re.search(r'alarms\.create\s*\(|\bsetInterval\s*\(', script)
        and re.search(r'\b(?:fetch|sendBeacon|axios\.[a-z]+)\s*\(\s*[\'"]https?://', script)
        for script in scripts
    ):
        signals.append(
            SuspiciousSignal(
                code="remote_heartbeat",
                title="Remote heartbeat or configuration fetch",
                severity=8,
                detail="A script contains both a recurring timer and a direct request to a remote URL.",
                evidence=["Recurring timer and remote request in the same script."],
            )
        )
        timeline.append("Detected code patterns consistent with remote config or heartbeat traffic.")

    remote_script = re.compile(
        r"""(?P<element>[\w$]+)\s*=\s*(?:document\.)?createElement\s*\(\s*['"]script['"]\s*\)"""
        r"""[\s\S]{0,600}?(?<![\w$])(?P=element)\.src\s*=\s*['"]https?://"""
    )
    if any(remote_script.search(script) for script in scripts):
        signals.append(
            SuspiciousSignal(
                code="remote_script_injection",
                title="Remote script injection",
                severity=45,
                detail="The extension appears to create script elements that load remote JavaScript into pages.",
                evidence=["Dynamic script element with remote src."],
            )
        )
        timeline.append("Detected dynamic loading of remote JavaScript into the page context.")

    has_csp_rule = any("content-security-policy" in text.lower() and "modifyHeaders" in text for text in text_blobs)
    has_modify_perm = {"webRequest", "webRequestBlocking", "declarativeNetRequest"} & set(permissions)
    if has_csp_rule and has_modify_perm:
        signals.append(
            SuspiciousSignal(
                code="csp_tampering",
                title="CSP or header tampering",
                severity=18,
                detail="The same file references Content-Security-Policy and header modification rules.",
                evidence=["content-security-policy + modifyHeaders"],
            )
        )
        timeline.append("Detected active request/response header tampering patterns.")

    obfuscation_markers = len(re.findall(r"_0x[a-f0-9]{4,}", combined, flags=re.IGNORECASE))
    eval_markers = len(re.findall(r"\beval\s*\(|\bFunction\s*\(", combined))
    if obfuscation_markers >= 20 or eval_markers >= 10:
        signals.append(
            SuspiciousSignal(
                code="obfuscation_or_eval",
                title="Heavy obfuscation or runtime code execution",
                severity=15,
                detail="The code contains multiple eval/Function calls or obfuscation markers.",
                evidence=[f"obfuscation markers: {obfuscation_markers}", f"runtime exec markers: {eval_markers}"],
            )
        )
        timeline.append("Detected heavy obfuscation or runtime code construction.")

    normalized_hosts = set(host_permissions)
    if normalized_hosts & _ALL_SITE_HOSTS and {"cookies", "webRequest", "tabs"} & set(permissions):
        signals.append(
            SuspiciousSignal(
                code="broad_host_cookie_combo",
                title="Broad host access with session-sensitive permissions",
                severity=20,
                detail="The extension can access broad host scopes alongside permissions often involved in session inspection or interception.",
                evidence=sorted({"cookies", "webRequest", "tabs"} & set(permissions)),
            )
        )
        timeline.append("Detected a powerful combination of all-sites access and session-sensitive permissions.")

    narrow_words = " ".join(
        value.lower()
        for value in [
            str(manifest.get("name", "")),
            str(manifest.get("description", "")),
        ]
    )
    if any(keyword in narrow_words for keyword in NARROW_PURPOSE_KEYWORDS) and (
        normalized_hosts & _ALL_SITE_HOSTS or {"cookies", "webRequestBlocking", "proxy"} & set(permissions)
    ):
        signals.append(
            SuspiciousSignal(
                code="purpose_permission_mismatch",
                title="Purpose-permission mismatch",
                severity=18,
                detail="The extension describes a narrow feature set but requests unusually broad browser access.",
                evidence=[manifest.get("name", ""), manifest.get("description", "")],
            )
        )
        timeline.append("Detected a mismatch between the stated purpose and the requested access scope.")

    # ── Data exfiltration ─────────────────────────────────
    has_cookie_read = bool(re.search(r'chrome\.cookies\.getAll|chrome\.cookies\.get\(', combined))
    has_external_send = bool(re.search(r'fetch\s*\(|XMLHttpRequest|\$\.ajax|axios\.|sendBeacon', combined))
    if has_cookie_read and has_external_send:
        signals.append(
            SuspiciousSignal(
                code="data_exfiltration",
                title="Cookie access and network capabilities",
                severity=0,
                detail="The package contains cookie reads and network APIs. Static co-occurrence does not establish that cookies are sent.",
                evidence=["chrome.cookies.getAll + external fetch/XHR"],
            )
        )
        timeline.append("Found cookie access and network APIs in the package.")

    # Keylogger
    if re.search(r'addEventListener\s*\(\s*[\'\"]key(?:down|press|up)[\'\"]', combined) and (
        re.search(r'document\.addEventListener|window\.addEventListener', combined)
    ):
        signals.append(
            SuspiciousSignal(
                code="keylogger_pattern",
                title="Keyboard event listeners",
                severity=0,
                detail="The package contains keyboard event listeners, which can implement shortcuts and other input features.",
                evidence=["document/window keydown/keypress listener"],
            )
        )
        timeline.append("Found keyboard event listeners in the package.")

    # Screen capture
    if re.search(r'chrome\.tabs\.captureVisibleTab|getDisplayMedia|captureStream', combined):
        signals.append(
            SuspiciousSignal(
                code="screen_capture",
                title="Screen capture capability",
                severity=0,
                detail="The extension can capture screenshots or screen recordings of browser tabs.",
                evidence=re.findall(r'captureVisibleTab|getDisplayMedia|captureStream', combined)[:3],
            )
        )
        timeline.append("Detected screen/tab capture capability.")

    # Clipboard theft
    if re.search(r'navigator\.clipboard\.readText|document\.execCommand\s*\(\s*[\'\"]paste[\'\"]', combined):
        signals.append(
            SuspiciousSignal(
                code="clipboard_theft",
                title="Clipboard reading",
                severity=0,
                detail="The extension reads clipboard content — could be used to steal copied passwords, keys, or sensitive data.",
                evidence=["navigator.clipboard.readText or execCommand('paste')"],
            )
        )
        timeline.append("Detected clipboard content reading.")

    # Crypto mining patterns
    if re.search(r'WebAssembly\.instantiate|WebAssembly\.compile', combined) and (
        re.search(r'stratum\+tcp://|coinhive|cryptonight|minergate', combined, re.IGNORECASE)
    ):
        signals.append(
            SuspiciousSignal(
                code="crypto_mining",
                title="Potential crypto mining",
                severity=35,
                detail="The extension loads WebAssembly modules with patterns associated with cryptocurrency mining.",
                evidence=["WebAssembly + mining pool indicators"],
            )
        )
        timeline.append("Detected WebAssembly usage with crypto mining indicators.")

    # Credential form access
    if ".value" in combined and any(
        _PASSWORD_SELECTOR.search(match["selector"]) for match in _LITERAL_SELECTOR.finditer(combined)
    ):
        signals.append(
            SuspiciousSignal(
                code="credential_access",
                title="Credential form access",
                severity=0,
                detail="The extension accesses password input fields and reads their values — legitimate for password managers, suspicious for others.",
                evidence=["querySelector('input[type=password]') + .value access"],
            )
        )
        timeline.append("Found password field selectors and value access in the package.")

    if not timeline:
        timeline.append("No high-confidence malicious code patterns were detected in the source code scan.")

    return signals, timeline, background_snippet, largest_obfuscated_string


# ── Scoring functions ──────────────────────────────────


def compute_reach_score(permissions: list[str], host_permissions: list[str]) -> int:
    """Compute the Reach Score (v4: renamed from Power Score).

    Measures the breadth of host/permission access an extension has.
    """
    hosts = set(host_permissions)
    requested = set(permissions)
    hosts.update(requested & _ALL_SITE_HOSTS)
    score = sum(REACH_WEIGHTS.get(permission, 2) for permission in requested - _ALL_SITE_HOSTS)
    if hosts & _ALL_SITE_HOSTS:
        score += 50 if hosts & {"<all_urls>", "all_urls", "*://*/*"} else min(50, 30 * len(hosts & _ALL_SITE_HOSTS))
    return min(score, 100)


def infer_category(name: str, description: str, permissions: list[str]) -> str | None:
    """Heuristically determine the extension's functional category."""
    text = f"{name} {description}".lower()
    for category, keywords in CATEGORY_KEYWORDS.items():
        if any(kw in text for kw in keywords):
            return category
    return None


def compute_anomaly_score(
    signals: list[SuspiciousSignal],
    intel_count: int,
    store_status: str,
    extension_id: str = "",
    category: str | None = None,
    permissions: list[str] | None = None,
) -> int:
    """Score independent behavioral evidence. Capabilities remain in the report."""
    context_only = {
        "broad_host_cookie_combo", "purpose_permission_mismatch", "credential_access",
        "keylogger_pattern", "data_exfiltration", "screen_capture", "clipboard_theft",
        "ai_deceptive_intent",
    }
    weights: dict[str, int] = {}
    for signal in signals:
        if signal.code not in context_only:
            weights[signal.code] = max(weights.get(signal.code, 0), signal.severity)
    return min(100, sum(weights.values()) + (40 if intel_count else 0))


def choose_verdict(
    reach_score: int,
    anomaly_score: int,
    intel_count: int,
    store_status: str,
    extension_id: str = "",
    reputation_score: int = -1,
    *,
    source_reviewed: bool = True,
) -> tuple[str, str | None]:
    """Classify evidence, keeping exposure and coverage visible independently."""
    if intel_count > 0:
        return "known_malicious", "Threat Intel Match"
    if anomaly_score >= 60:
        return "suspicious", None
    if anomaly_score >= 30:
        return "moderate_risk", None
    if not source_reviewed:
        return "unknown", "Source code unavailable"
    if store_status == "unavailable_or_removed":
        return "low_concern", "Store listing unavailable"
    if anomaly_score < 15 and is_trusted(extension_id):
        return "trusted", "Allowlist"
    if anomaly_score < 15 and reputation_score >= 70:
        return "trusted", None
    return "low_concern", "Broad access" if reach_score >= 50 else None

