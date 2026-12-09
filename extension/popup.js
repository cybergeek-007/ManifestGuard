import { collectExtensions } from "./inventory.js";

const DEFAULT_BACKEND = "http://localhost:8000";

const els = {
  intro: document.getElementById("intro"),
  progress: document.getElementById("progress"),
  result: document.getElementById("result"),
  error: document.getElementById("error"),
  backendUrl: document.getElementById("backend-url"),
  workspaceKey: document.getElementById("workspace-key"),
  enableAi: document.getElementById("enable-ai"),
  scanBtn: document.getElementById("scan-btn"),
  countHint: document.getElementById("count-hint"),
  progressText: document.getElementById("progress-text"),
  resultBadge: document.getElementById("result-badge"),
  resultText: document.getElementById("result-text"),
  openReport: document.getElementById("open-report"),
  rescan: document.getElementById("rescan"),
  errorText: document.getElementById("error-text"),
  retry: document.getElementById("retry"),
};

let lastReportUrl = null;

function show(panel) {
  for (const p of [els.intro, els.progress, els.result, els.error]) {
    p.classList.add("hidden");
  }
  panel.classList.remove("hidden");
}

function normalizeBase(url) {
  const endpoint = new URL(url.trim() || DEFAULT_BACKEND);
  const loopback = ["localhost", "127.0.0.1"].includes(endpoint.hostname);
  if ((endpoint.protocol !== "https:" && !(loopback && endpoint.protocol === "http:"))
      || endpoint.username || endpoint.password || endpoint.pathname !== "/" || endpoint.search || endpoint.hash) {
    throw new Error("Enter a backend origin such as http://localhost:8000.");
  }
  return endpoint.origin;
}

/** Derive the dashboard URL from the backend URL.
 *  Backend on :8000 -> frontend on :5173 (Vite dev) by convention;
 *  for same-origin/prod deployments we just use the backend origin. */
function deriveFrontendUrl(backendBase) {
  try {
    const u = new URL(backendBase);
    if (u.hostname === "manifestguard-backend.onrender.com") {
      return "https://manifest-guard.vercel.app";
    }
    if (u.port === "8000" && ["localhost", "127.0.0.1"].includes(u.hostname)) {
      u.port = "5173";
      return u.origin;
    }
    return u.origin;
  } catch {
    return backendBase;
  }
}

async function loadSettings() {
  const stored = await chrome.storage.local.get(["backendUrl", "enableAi"]);
  els.backendUrl.value = stored.backendUrl || DEFAULT_BACKEND;
  els.enableAi.checked = Boolean(stored.enableAi);
  await refreshCount();
}

async function refreshCount() {
  try {
    const all = await chrome.management.getAll();
    const count = all.filter(
      (e) => e.type === "extension" && e.id !== chrome.runtime.id,
    ).length;
    els.countHint.textContent = `${count} extension${count === 1 ? "" : "s"} ready to audit.`;
  } catch {
    els.countHint.textContent = "";
  }
}

async function runScan() {
  show(els.progress);
  els.progressText.textContent = "Collecting installed extensions…";

  try {
    const backendBase = normalizeBase(els.backendUrl.value);
    const backend = new URL(backendBase);
    const builtIn = ["localhost", "127.0.0.1", "manifestguard-backend.onrender.com"].includes(backend.hostname);
    if (!builtIn && !await chrome.permissions.request({ origins: [`${backend.origin}/*`] })) {
      throw new Error("Allow access to the configured backend to run the scan.");
    }
    const enableAi = els.enableAi.checked;
    const key = els.workspaceKey.value.trim();
    await chrome.storage.local.set({ backendUrl: backendBase, enableAi });
    chrome.runtime.sendMessage({ type: "audit-started" }).catch(() => {});
    const extensions = await collectExtensions();

    if (extensions.length === 0) {
      throw new Error("No other extensions found to audit.");
    }

    els.progressText.textContent = `Analyzing ${extensions.length} extensions (downloading source, running detectors)…`;

    const resp = await fetch(`${backendBase}/api/scans/installed`, {
      method: "POST",
      redirect: "error",
      headers: { "Content-Type": "application/json", ...(key ? { Authorization: `Bearer ${key}` } : {}) },
      body: JSON.stringify({ extensions, enableAi }),
    });

    if (!resp.ok) {
      const body = await resp.json().catch(() => null);
      throw new Error(typeof body?.detail === "string" ? body.detail : `Backend responded ${resp.status}.`);
    }

    els.workspaceKey.value = "";
    const { scanId } = await resp.json();
    if (!/^[a-f0-9]{32}$/.test(scanId)) throw new Error("The backend did not return a scan ID.");
    const frontend = deriveFrontendUrl(backendBase);
    lastReportUrl = `${frontend}/#scan=${encodeURIComponent(scanId)}`;
    els.resultBadge.className = "result-badge";
    els.resultBadge.textContent = "Scan started";
    els.resultText.textContent = "Open the dashboard to follow the scan and view its findings.";
    show(els.result);
  } catch (err) {
    els.errorText.textContent =
      err instanceof Error ? err.message : "Something went wrong during the scan.";
    show(els.error);
  }
}

els.scanBtn.addEventListener("click", runScan);
els.retry.addEventListener("click", () => show(els.intro));
els.rescan.addEventListener("click", () => show(els.intro));
els.openReport.addEventListener("click", () => {
  if (lastReportUrl) chrome.tabs.create({ url: lastReportUrl });
});

loadSettings();
