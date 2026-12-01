/**
 * Parse an API timestamp. Postgres returns offsets ("…+00:00"); SQLite (dev) drops them. The control plane always
 * stores UTC, so a timestamp without an offset is UTC — never the browser's local time.
 */
export function parseApiDate(value: string | null | undefined): Date {
  if (!value) return new Date(NaN);
  const hasOffset = /([zZ]|[+-]\d{2}:?\d{2})$/.test(value);
  return new Date(hasOffset ? value : `${value}Z`);
}

export function apiTime(value: string | null | undefined): number {
  return parseApiDate(value).getTime();
}

export function timeAgo(value: string | null | undefined): string {
  const t = apiTime(value);
  if (Number.isNaN(t)) return "—";
  const s = Math.max(0, (Date.now() - t) / 1000);
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return parseApiDate(value).toLocaleDateString();
}

export function formatDateTime(value: string | null | undefined): string {
  const d = parseApiDate(value);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString();
}
