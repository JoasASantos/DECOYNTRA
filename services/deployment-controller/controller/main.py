"""Narrowly scoped Deployment Controller.

Accepts authenticated asset deploy/retire directives from the Control Plane
and configures the isolated Deception Runtime without Docker socket privileges.
"""

from __future__ import annotations

import hmac
import os
from typing import Any, Literal

import httpx
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

DECEPTION_RUNTIME_URL = os.getenv("DECEPTION_RUNTIME_URL", "http://localhost:8081").rstrip("/")
CONTROLLER_TOKEN = os.getenv("CONTROLLER_TOKEN", "dev-controller-token-change-me")


class AssetDeploymentCommand(BaseModel):
    action: Literal["deploy", "retire"]
    asset_id: str
    tenant_id: str
    template_id: str
    endpoint_path: str
    campaign_id: str | None = None
    config_version: int = 1
    routes: dict[str, dict[str, Any]] = {}
    counter_agent: dict[str, Any] = {}
    edge_key: str = ""


app = FastAPI(title="DECOYNTRA Deployment Controller", version="0.1.0")


@app.get("/healthz")
def healthz():
    return {"status": "ok", "service": "deployment-controller", "docker_socket": False}


def _auth(token: str | None) -> None:
    if not token or not hmac.compare_digest(token, CONTROLLER_TOKEN):
        raise HTTPException(status_code=401, detail="Unauthorized controller request.")


@app.get("/controller/assets")
async def list_runtime_assets(x_controller_token: str | None = Header(default=None)):
    """Routes the runtime currently serves (asset, tenant, config digest)."""
    _auth(x_controller_token)
    async with httpx.AsyncClient(timeout=4.0) as client:
        resp = await client.get(f"{DECEPTION_RUNTIME_URL}/_internal/routes", headers={"X-Controller-Token": CONTROLLER_TOKEN})
        resp.raise_for_status()
        return resp.json()


@app.post("/controller/assets")
async def apply_asset_deployment(
    cmd: AssetDeploymentCommand,
    x_controller_token: str | None = Header(default=None),
):
    if not x_controller_token or not hmac.compare_digest(x_controller_token, CONTROLLER_TOKEN):
        raise HTTPException(status_code=401, detail="Unauthorized controller request.")

    async with httpx.AsyncClient(timeout=4.0) as client:
        if cmd.action == "deploy":
            resp = await client.post(
                f"{DECEPTION_RUNTIME_URL}/_internal/routes",
                headers={"X-Controller-Token": CONTROLLER_TOKEN},
                json=cmd.model_dump(exclude={"action"}),
            )
            resp.raise_for_status()
            return {"status": "deployed", "runtime_response": resp.json()}

        resp = await client.delete(
            f"{DECEPTION_RUNTIME_URL}/_internal/routes/{cmd.asset_id}",
            headers={"X-Controller-Token": CONTROLLER_TOKEN},
        )
        resp.raise_for_status()
        return {"status": "retired", "runtime_response": resp.json()}
