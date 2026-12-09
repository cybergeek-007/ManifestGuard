"""Server-side CRX downloader and analyzer.

Downloads extension packages from Google's CRX update servers, extracts
the ZIP contents, and runs the behavioral code scanner on the extracted
source files.  This enables deep source-code analysis in online mode
without needing local filesystem access to the user's browser profile.
"""
from __future__ import annotations

import io
import re
import shutil
import ssl
import struct
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from backend.store import CHROME_UPDATE_VERSION

# ── CRX download endpoint ───────────────────────────────────
# Google's update server — returns a redirect to the actual CRX file.
CRX_DOWNLOAD_URL = (
    "https://clients2.google.com/service/update2/crx"
    f"?response=redirect&prodversion={CHROME_UPDATE_VERSION}"
    "&acceptformat=crx2,crx3"
    "&x=id%3D{extension_id}%26installsource%3Dondemand%26uc"
)

_USER_AGENT = f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/{CHROME_UPDATE_VERSION}"
_DOWNLOAD_HOSTS = {"clients2.google.com", "clients2.googleusercontent.com", "redirector.gvt1.com"}


class _ChromeDownloadRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        if url.scheme != "https" or url.hostname not in _DOWNLOAD_HOSTS or url.port not in {443, None}:
            raise urllib.error.URLError("Unexpected Chrome download host")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@dataclass(slots=True)
class CrxDownloadResult:
    """Result of a CRX download attempt."""

    extension_id: str
    success: bool
    extract_dir: Path | None = None
    manifest: dict[str, Any] | None = None
    error: str = ""
    file_count: int = 0


def _strip_crx_header(data: bytes) -> bytes:
    """Strip the CRX2/CRX3 header from a .crx file to get the ZIP payload.

    CRX3 format:
      - 4 bytes: magic number "Cr24"
      - 4 bytes: version (3)
      - 4 bytes: header length
      - N bytes: signed header protobuf
      - remaining: ZIP archive

    CRX2 format:
      - 4 bytes: magic number "Cr24"
      - 4 bytes: version (2)
      - 4 bytes: public key length
      - 4 bytes: signature length
      - N bytes: public key
      - M bytes: signature
      - remaining: ZIP archive
    """
    if len(data) < 16:
        return data

    magic = data[:4]
    if magic != b"Cr24":
        # Not a CRX file — maybe it's already a ZIP
        if data[:2] == b"PK":
            return data
        return data

    version = struct.unpack("<I", data[4:8])[0]

    if version == 3:
        # CRX3: header length at bytes 8-12
        header_length = struct.unpack("<I", data[8:12])[0]
        zip_start = 12 + header_length
        return data[zip_start:]
    elif version == 2:
        # CRX2: public key length + signature length
        pk_length = struct.unpack("<I", data[8:12])[0]
        sig_length = struct.unpack("<I", data[12:16])[0]
        zip_start = 16 + pk_length + sig_length
        return data[zip_start:]
    else:
        # Unknown version — try to find ZIP magic
        pk_offset = data.find(b"PK")
        if pk_offset > 0:
            return data[pk_offset:]
        return data


def _download_crx(extension_id: str, output: BinaryIO, timeout: float = 20.0) -> str | None:
    """Stream a bounded package to disk, returning a coverage reason on failure."""
    if not re.fullmatch(r"[a-p]{32}", extension_id):
        return "Invalid Chrome extension ID"
    url = CRX_DOWNLOAD_URL.format(extension_id=extension_id)
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), _ChromeDownloadRedirect()
    )
    max_size = 64 * 1024 * 1024
    deadline = time.monotonic() + timeout
    try:
        with opener.open(request, timeout=timeout) as resp:
            if resp.status == 204:
                return "Chrome Web Store did not provide a package"
            while chunk := resp.read1(256 * 1024):
                if time.monotonic() > deadline:
                    return "Package download exceeded the time limit"
                if output.tell() + len(chunk) > max_size:
                    return "Chrome Web Store package exceeds the 64 MB download limit"
                output.write(chunk)
            if not output.tell():
                return "Chrome Web Store did not provide a package"
            output.seek(0)
    except urllib.error.HTTPError as exc:
        return f"Chrome Web Store package request returned HTTP {exc.code}"
    except (OSError, ValueError):
        return "Chrome Web Store package download failed"
    return None


def extract_crx(crx_data: bytes | BinaryIO, dest_dir: Path) -> bool:
    """Extract a CRX file to a destination directory.

    ZIP offsets are relative to the package's ZIP data, so zipfile handles
    the CRX prefix directly.
    """
    archive = io.BytesIO(crx_data) if isinstance(crx_data, bytes) else crx_data
    dest_resolved = dest_dir.resolve()

    try:
        with zipfile.ZipFile(archive) as zf:
            remaining = 32 * 1024 * 1024
            files = sorted(zf.infolist(), key=lambda info: (
                info.filename != "manifest.json", not info.filename.startswith("_locales/"),
            ))
            for info in files:
                if Path(info.filename).suffix.lower() not in {".js", ".mjs", ".cjs", ".html", ".json"}:
                    continue
                # Skip very large files (> 1MB) to prevent abuse
                if info.file_size > min(1024 * 1024, remaining):
                    continue
                target = (dest_dir / info.filename.replace("\\", "/")).resolve()
                if not target.is_relative_to(dest_resolved):
                    continue
                zf.extract(info, dest_dir)
                remaining -= info.file_size
                if not remaining:
                    break
        return True
    except (OSError, RuntimeError, ValueError, zipfile.BadZipFile):
        return False


def download_and_extract(extension_id: str) -> CrxDownloadResult:
    """Download a CRX from Google and extract it to a temp directory.

    Returns a CrxDownloadResult with the extraction directory and manifest.
    The caller is responsible for cleaning up the temp directory.
    """
    import json

    result = CrxDownloadResult(extension_id=extension_id, success=False)

    with tempfile.TemporaryFile() as package:
        result.error = _download_crx(extension_id, package) or ""
        if result.error:
            return result

        temp_dir = Path(tempfile.mkdtemp(prefix=f"mg_crx_{extension_id[:8]}_"))
        if not extract_crx(package, temp_dir):
            shutil.rmtree(temp_dir, ignore_errors=True)
            result.error = "Failed to extract CRX archive"
            return result

    # Read manifest
    manifest_path = temp_dir / "manifest.json"
    if not manifest_path.exists():
        shutil.rmtree(temp_dir, ignore_errors=True)
        result.error = "No manifest.json found in CRX"
        return result

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8", errors="ignore"))
        if not isinstance(manifest, dict):
            raise ValueError("Expected a manifest object")
    except Exception:
        shutil.rmtree(temp_dir, ignore_errors=True)
        result.error = "Failed to parse manifest.json"
        return result

    # Count extracted files
    file_count = sum(1 for _ in temp_dir.rglob("*") if _.is_file())

    result.success = True
    result.extract_dir = temp_dir
    result.manifest = manifest
    result.file_count = file_count
    return result


def cleanup_extraction(extract_dir: Path | None) -> None:
    """Remove a temporary extraction directory."""
    if extract_dir and extract_dir.exists():
        shutil.rmtree(extract_dir, ignore_errors=True)
