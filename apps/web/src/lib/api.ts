const TOKEN_STORAGE_KEY = "decoyntra_token";

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_STORAGE_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

let refreshInFlight: Promise<boolean> | null = null;

/** Rotate session via the httpOnly refresh cookie; concurrent callers share one request. */
function refreshSession(): Promise<boolean> {
  if (!refreshInFlight) {
    refreshInFlight = fetch("/api/v1/auth/refresh", { method: "POST", credentials: "same-origin" })
      .then(async (r) => {
        if (!r.ok) return false;
        const body = (await r.json()) as { access_token: string };
        setStoredToken(body.access_token);
        return true;
      })
      .catch(() => false)
      .finally(() => {
        refreshInFlight = null;
      });
  }
  return refreshInFlight;
}

export async function apiFetch<T>(path: string, init: RequestInit = {}, retried = false): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (!headers.has("Content-Type") && init.body) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const resp = await fetch(`/api/v1${path}`, { ...init, headers });
  if (resp.status === 401 && !retried && !path.startsWith("/auth/")) {
    if (await refreshSession()) {
      return apiFetch<T>(path, init, true);
    }
    setStoredToken(null);
  }
  if (!resp.ok) {
    const body = await resp.json().catch(() => ({ detail: `Request failed (${resp.status})` }));
    throw new Error(body.detail || `HTTP ${resp.status}`);
  }
  if (resp.status === 204) {
    return undefined as T;
  }
  return resp.json() as Promise<T>;
}
