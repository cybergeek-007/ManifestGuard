const API_BASE = import.meta.env.VITE_MANIFESTGUARD_API_URL ?? "http://127.0.0.1:8000/api";
const TOKEN_KEY = "mg-workspace-access";
let accessToken = "";

try { accessToken = sessionStorage.getItem(TOKEN_KEY) ?? ""; } catch { /* storage can be unavailable */ }

export function setWorkspaceKey(key: string): void {
  accessToken = key;
  try {
    if (key) sessionStorage.setItem(TOKEN_KEY, key);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch { /* the current page can still use the key in memory */ }
}

export const SESSION_EXPIRED_EVENT = "manifestguard:session-expired";

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

async function fetchApi(path: string, init?: RequestInit, key?: string): Promise<Response> {
  const headers = new Headers(init?.headers);
  const credential = key ?? accessToken;
  if (credential) headers.set("Authorization", `Bearer ${credential}`);
  const response = await fetch(`${API_BASE}${path}`, { ...init, headers, redirect: "error" });
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    if (response.status === 401 && key === undefined) {
      setWorkspaceKey("");
      window.dispatchEvent(new Event(SESSION_EXPIRED_EVENT));
    }
    const detail = typeof body?.detail === "string" ? body.detail : `Request failed (${response.status}).`;
    const requestId = response.status >= 500 ? response.headers.get("X-Request-ID") : null;
    throw new ApiError(response.status, requestId ? `${detail} Reference ${requestId}.` : detail);
  }
  return response;
}

export async function request<T>(path: string, init?: RequestInit): Promise<T> {
  return (await fetchApi(path, init)).json() as Promise<T>;
}

export async function checkWorkspaceAccess(signal?: AbortSignal, key?: string): Promise<{ authenticated: boolean }> {
  return (await fetchApi("/session", { signal }, key)).json();
}

export async function fetchReport(path: string): Promise<Blob> {
  return (await fetchApi(path)).blob();
}
