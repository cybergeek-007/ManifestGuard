import { collectExtensions } from "./inventory.js";

/* ManifestGuard companion background service worker.
 *
 * Reacts to extension install/uninstall/enable events so the badge can hint
 * that a re-audit is worthwhile after the extension landscape changes.
 */

function markStale() {
  chrome.action.setBadgeText({ text: "!" });
  chrome.action.setBadgeBackgroundColor({ color: "#f59e0b" });
}

function clearBadge() {
  chrome.action.setBadgeText({ text: "" });
}

chrome.runtime.onInstalled.addListener(() => {
  clearBadge();
});

if (chrome.management?.onInstalled) {
  chrome.management.onInstalled.addListener(markStale);
  chrome.management.onUninstalled.addListener(markStale);
  chrome.management.onEnabled.addListener(markStale);
}

// Clear the stale badge once the user opens the popup to run an audit.
chrome.runtime.onMessage.addListener((msg) => {
  if (msg?.type === "audit-started") clearBadge();
});

const dashboardOrigins = new Set([
  "https://manifest-guard.vercel.app",
  "https://manifestguard.onrender.com",
  "http://localhost:5173",
  "http://127.0.0.1:5173",
  "http://localhost:5181",
  "http://127.0.0.1:5181",
]);

chrome.runtime.onMessageExternal.addListener((message, sender, respond) => {
  if (sender.frameId !== 0 || !dashboardOrigins.has(sender.origin)) return;
  if (message?.type === "manifestguard:ping") {
    respond({ ready: true });
    return;
  }
  if (message?.type === "manifestguard:inventory") {
    collectExtensions().then(extensions => {
      clearBadge();
      respond({ extensions });
    }).catch(() => respond({ error: "Chrome could not read the extension inventory." }));
    return true;
  }
});
