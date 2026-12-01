# DECOYNTRA — Threat Model (STRIDE + AI-Specific Risks)

| ID | Threat | Category | Affected Boundary | Mitigation |
| :--- | :--- | :--- | :--- | :--- |
| TM-01 | Cross-tenant data leakage via forged `tenant_id` in query/body | Information Disclosure / Elevation | B3 (Control Plane) | Derive `tenant_id` solely from verified JWT/session; enforce repository tenant filtering + PostgreSQL RLS (`FORCE ROW LEVEL SECURITY`). |
| TM-02 | Prompt injection embedded in HTTP headers/bodies sent to synthetic services | Tampering / AI Manipulation | B2 & B4 (Runtime → CORTEX) | Mark telemetry as untrusted data with strict structural isolation; strip control tokens; enforce strict Pydantic schema on AI output; validate via deterministic policy engine; require human approval. |
| TM-03 | Credential harvesting via deception login forms | Privacy / Compliance | B1 & B2 (Runtime → Ingestion) | Never store submitted passwords/tokens/cookies; replace secret field values with `[REDACTED_SECRET]` and hash-free presence boolean before event creation. |
| TM-04 | Compromised deception runtime pivoting to production or DB | Lateral Movement | B1 (Data Plane) | `internal: true` Docker network, non-root container (`uid 10001`), read-only filesystem, dropped Linux capabilities, no Docker socket, no DB/Redis credentials in runtime env. |
| TM-05 | Event flooding / replay / DoS against ingestion pipeline | Denial of Service | B2 (Ingestion API) | Rate limiting per sensor/IP, `idempotency_key` deduplication, Redis stream `MAXLEN` backpressure, DLQ (`decoyntra:events:dlq`), bounded payload size (64 KB). |
| TM-06 | SSRF via integration webhook URLs or deployment targets | Server-Side Request Forgery | Control Plane Egress | Strict URL allowlist/scheme validation (`https://` or explicit allowlist), block RFC1918/link-local/metadata IPs (`169.254.169.254`, `127.0.0.0/8`, `10.0.0.0/8`, etc.) unless explicitly configured for lab mode. |
| TM-07 | Broken Access Control (viewer attempting deploy/approve) | Elevation of Privilege | Control Plane API | Explicit RBAC dependency checks (`require_roles(...)`) on every mutating endpoint + audit log entry for denied access attempts. |
| TM-08 | Audit log tampering after compromise | Repudiation | Control Plane DB | Append-only audit table with SHA-256 hash chaining (`prev_hash` + `payload` → `entry_hash`) and verification endpoint. |
| TM-09 | CSRF on cookie-authenticated browser sessions | Spoofing | Browser → API | Double-submit / `X-CSRF-Token` validation for cookie-based mutations, `SameSite=Lax`, `HttpOnly` cookie flags. |
