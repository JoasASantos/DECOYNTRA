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

/** Error carrying the HTTP status so callers (and the query retry policy) can tell 4xx from transient failures. */
export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
    this.name = "ApiError";
  }
}

/** FastAPI returns a string for HTTPException and a list of field errors for 422 validation failures. */
function formatDetail(detail: unknown): string {
  if (typeof detail === "string") return detail;
  if (detail && typeof detail === "object" && "message" in detail) {
    const d = detail as { message: string; errors?: string[] };
    const extra = (d.errors ?? []).filter((e) => e !== d.message);
    return extra.length ? `${d.message} ${extra.join(" ")}` : d.message;
  }
  if (Array.isArray(detail)) {
    return detail
      .map((d: { loc?: unknown[]; msg?: string }) => {
        const field = (d.loc ?? []).filter((x) => x !== "body").join(".");
        return field ? `${field}: ${d.msg}` : d.msg;
      })
      .filter(Boolean)
      .join("; ");
  }
  return "";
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

  let resp: Response;
  try {
    resp = await fetch(`/api/v1${path}`, { ...init, headers });
  } catch {
    throw new ApiError(0, "The control plane is unreachable. Check your connection; requests retry automatically.");
  }
  // Only credential-exchange calls skip the silent refresh; /auth/me must refresh, it runs at every page load.
  const noRefresh = ["/auth/login", "/auth/register", "/auth/refresh", "/auth/logout"].some((p) => path.startsWith(p));
  if (resp.status === 401 && !retried && !noRefresh) {
    if (await refreshSession()) {
      return apiFetch<T>(path, init, true);
    }
    setStoredToken(null);
  }
  if (!resp.ok) {
    const body = await resp.json().catch(() => null);
    throw new ApiError(resp.status, formatDetail(body?.detail) || `Request failed with HTTP ${resp.status}`);
  }
  if (resp.status === 204) {
    return undefined as T;
  }
  return resp.json() as Promise<T>;
}
