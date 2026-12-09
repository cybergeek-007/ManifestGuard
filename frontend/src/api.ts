import type { ExtensionFinding, Recommendation, ScanRecord, WatchEntry } from "./types";
import { getAIHeaders } from "./components/AISettings";
import { ApiError, fetchReport, request } from "./transport";

export function listScans(): Promise<ScanRecord[]> {
  return request<ScanRecord[]>("/scans");
}

export type InstalledExtension = {
  id: string;
  name: string;
  version: string;
  description: string;
  permissions: string[];
  hostPermissions: string[];
  enabled: boolean;
  installType: string;
  homepageUrl?: string;
};

export function startInstalledScan(
  extensions: InstalledExtension[], enableAi: boolean,
): Promise<{ scanId: string }> {
  return request("/scans/installed", {
    method: "POST",
    headers: { "Content-Type": "application/json", ...(enableAi ? getAIHeaders() : {}) },
    body: JSON.stringify({ extensions, enableAi }),
  });
}

interface InstalledScanProgress {
  status: string;
  processed?: number;
  total?: number;
  error?: string;
}

export async function waitForInstalledScan(
  scanId: string, onProgress: (message: string) => void, signal?: AbortSignal,
): Promise<void> {
  let consecutiveFailures = 0;
  while (!signal?.aborted) {
    let result: InstalledScanProgress;
    try {
      result = await request<InstalledScanProgress>(`/scans/installed/${scanId}`, { signal });
      consecutiveFailures = 0;
    } catch (error) {
      if (signal?.aborted) return;
      const temporary = error instanceof TypeError || (error instanceof ApiError && error.status >= 500);
      if (!temporary || ++consecutiveFailures > 5) throw error;
      onProgress("Reconnecting to the scan…");
      await new Promise(resolve => window.setTimeout(resolve, Math.min(1000 * 2 ** consecutiveFailures, 8000)));
      continue;
    }
    if (result.status === "completed") return;
    if (result.status === "queued") onProgress("Waiting for a scan worker…");
    else if (result.status !== "running") throw new Error(result.error || "The scan failed. Start a new scan to retry.");
    else if (result.processed != null && result.total != null && result.total > 0) {
      const extensions = result.total === 1 ? "extension" : "extensions";
      onProgress(result.processed === result.total
        ? "Preparing the scan report…"
        : `Analyzed ${result.processed} of ${result.total} ${extensions}…`);
    }
    await new Promise(resolve => window.setTimeout(resolve, 2000));
  }
  signal?.throwIfAborted();
}

export function fetchScan(scanId: string): Promise<ScanRecord> {
  return request<ScanRecord>(`/scans/${scanId}`);
}

export function fetchExtensions(scanId: string): Promise<ExtensionFinding[]> {
  return request<ExtensionFinding[]>(`/scans/${scanId}/extensions`);
}

export function fetchExtension(scanId: string, extensionId: string): Promise<ExtensionFinding> {
  return request<ExtensionFinding>(`/scans/${scanId}/extensions/${extensionId}`);
}

export function fetchRecommendations(scanId: string, extensionId: string): Promise<Recommendation[]> {
  return request<Recommendation[]>(`/scans/${scanId}/extensions/${extensionId}/recommendations`);
}

export function downloadReport(scanId: string, formatName: "csv" | "json" | "html" | "pdf"): Promise<Blob> {
  return fetchReport(`/scans/${scanId}/reports/${formatName}`);
}

export function chatWithExtension(scanId: string, extensionId: string, message: string): Promise<{reply: string}> {
  return request<{reply: string}>(`/scans/${scanId}/extensions/${extensionId}/chat`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...getAIHeaders() },
    body: JSON.stringify({ message }),
  });
}
export function scanSingleExtension(extensionId: string, enableAi: boolean = false): Promise<ScanRecord> {
  return request("/scans/single", {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(enableAi ? getAIHeaders() : {}) },
    body: JSON.stringify({ extensionId, enableAi }),
  });
}

// ── Watchlist / continuous monitoring ──────────────────────

export function listWatchlist(): Promise<WatchEntry[]> {
  return request<WatchEntry[]>("/watchlist");
}

export function addToWatchlist(extensionId: string): Promise<{ status: string; name?: string }> {
  return request("/watchlist", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ extensionId }),
  });
}

export function removeFromWatchlist(extensionId: string): Promise<{ status: string }> {
  return request(`/watchlist/${extensionId}`, { method: "DELETE" });
}

export function checkWatchedExtension(extensionId: string): Promise<{
  extensionId: string;
  status: 'complete' | 'source_unavailable' | 'superseded';
  newAlerts: Array<{ type: string; severity: string; message: string; at: string }>;
}> {
  return request(`/watchlist/${extensionId}/check`, {
    method: "POST",
  });
}

/** Extract extension ID from CWS URL or raw ID */
export function parseExtensionInput(input: string): string | null {
  const trimmed = input.trim();
  if (/^[a-p]{32}$/.test(trimmed)) return trimmed;
  try {
    const url = new URL(trimmed);
    if (url.protocol !== "https:" || url.username || url.password || url.port) return null;
    const prefix = url.hostname === "chromewebstore.google.com" ? "/detail/"
      : url.hostname === "chrome.google.com" ? "/webstore/detail/" : null;
    if (!prefix || !url.pathname.startsWith(prefix)) return null;
    return url.pathname.slice(prefix.length).match(/^(?:[^/]+\/)?([a-p]{32})\/?$/)?.[1] ?? null;
  } catch {
    return null;
  }
}
