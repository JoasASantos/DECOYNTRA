"""Decoy files for source repositories (deception-as-code).

Each decoy looks like something an engineer would plausibly commit and an attacker (or an agent reading a cloned
repository) would want to use: an environment file, a service configuration, a break-glass runbook. Every credential
inside is a canary bound to the repository and path, and every URL points at a real deployed lure, so any use is
detected and traced back to exactly where the bait was planted.

Workflow files (.github/) and executable scripts are deliberately not offered: a decoy must never run.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

DECOY_KINDS: dict[str, dict[str, str]] = {
    "env_file": {
        "label": "Environment file",
        "default_path": ".env.staging",
        "description": "Staging variables with an internal API URL and key.",
    },
    "service_config": {
        "label": "Service configuration",
        "default_path": "config/internal-services.yaml",
        "description": "Internal service endpoints with a service-account token.",
    },
    "runbook": {
        "label": "Break-glass runbook",
        "default_path": "docs/runbooks/break-glass-access.md",
        "description": "Emergency access steps with an admin URL and token.",
    },
}


@dataclass(frozen=True)
class DecoyFile:
    path: str
    content: str
    canaries: list[str]
    title: str
    commit_message: str


def _env(url: str, t: list[str]) -> str:
    return f"""# Staging environment, kept for the ledger migration. Values rotate monthly.
APP_ENV=staging
LOG_LEVEL=info
LEDGER_API_URL={url}
LEDGER_API_KEY={t[0]}
LEDGER_SERVICE_ACCOUNT=svc-ledger-sync
REPORTING_EXPORT_URL={url.rstrip('/')}/v1/ledger/export
REPORTING_EXPORT_TOKEN={t[1]}
FEATURE_SETTLEMENTS_V2=true
"""


def _config(url: str, t: list[str]) -> str:
    return f"""# Internal service registry (read by the sync worker)
services:
  ledger:
    base_url: {url}
    auth:
      type: bearer
      token: {t[0]}
  reporting:
    base_url: {url.rstrip('/')}/v1
    service_account:
      client_id: svc-reporting
      client_secret: {t[1]}
  retries: 3
  timeout_seconds: 10
"""


def _runbook(url: str, t: list[str]) -> str:
    return f"""# Break-glass access to the ledger admin API

Use only during a P1 when SSO is down. Every use must be recorded in the incident channel.

1. Call the admin endpoint with the emergency token:

   ```
   curl -H "Authorization: Bearer {t[0]}" {url.rstrip('/')}/admin
   ```

2. If the token is rejected, use the secondary service account `svc-breakglass` with key `{t[1]}`.
3. Revoke the session afterwards from the admin console.
"""


GENERATORS: dict[str, Callable[[str, list[str]], str]] = {"env_file": _env, "service_config": _config, "runbook": _runbook}


def build_decoy(kind: str, path: str | None, lure_url: str, canaries: list[str]) -> DecoyFile:
    if kind not in GENERATORS:
        raise ValueError(f"Unknown decoy kind '{kind}'.")
    final_path = (path or DECOY_KINDS[kind]["default_path"]).strip().lstrip("/")
    return DecoyFile(
        path=final_path,
        content=GENERATORS[kind](lure_url, canaries),
        canaries=canaries,
        title=f"Add {DECOY_KINDS[kind]['label'].lower()} ({final_path})",
        commit_message=f"chore: add {final_path}",
    )


def pull_request_body(kind: str, path: str, placement_id: str) -> str:
    return (
        f"This pull request was opened by the security team's deception platform (DECOYNTRA).\n\n"
        f"It adds a **decoy** `{path}` ({DECOY_KINDS[kind]['label'].lower()}). The credentials and URLs inside are "
        f"synthetic: they grant no access and only point at an isolated lure. If anyone or anything uses them, the "
        f"security team is alerted with this repository and path as the source.\n\n"
        f"- Merge it as-is; do not reference these values from real code.\n"
        f"- Do not move the values to a secrets manager or rotate them.\n"
        f"- Placement `{placement_id}`. Questions: ask the security team.\n"
    )
