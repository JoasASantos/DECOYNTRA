"""Security validation: run and review the Autonomous Adversary Benchmark."""

from __future__ import annotations

import json
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response, status
from proof.benchmark import CONFIGS, PROFILES, run_benchmark
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import BenchmarkRun
from app.db.session import get_db, set_tenant_rls_context
from app.services.audit import record_audit_event

router = APIRouter(prefix="/validation/benchmarks", tags=["Security validation"])


class RunRequest(BaseModel):
    seeds: int = Field(default=5, ge=1, le=20)


def _summary(row: BenchmarkRun, full: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": row.id, "benchmark_version": row.benchmark_version, "behavior_model_version": row.behavior_model_version,
        "seeds": row.seeds, "duration_ms": row.duration_ms, "created_at": row.created_at.isoformat(),
        **json.loads(row.summary_json),
    }
    if full:
        data["runs"] = json.loads(row.runs_json)
    return data


@router.get("/catalog")
def catalog(principal: Principal = Depends(get_current_principal)):
    """What a run will exercise: configurations and adversary profiles with their ground truth."""
    return {
        "configs": {k: v["label"] for k, v in CONFIGS.items()},
        "profiles": [{"id": p.id, "label": p.label, "truth": p.truth, "expected_framework": p.framework, "hostile": p.hostile} for p in PROFILES],
    }


@router.get("")
def list_runs(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    rows = db.scalars(select(BenchmarkRun).where(BenchmarkRun.tenant_id == principal.tenant_id)
                      .order_by(desc(BenchmarkRun.created_at)).limit(20)).all()
    return [_summary(r) for r in rows]


@router.post("", status_code=status.HTTP_201_CREATED)
def run(payload: RunRequest, principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
        db: Session = Depends(get_db)):
    """Runs synchronously (in-memory, ~5 ms per scenario run); writes no telemetry or detections."""
    set_tenant_rls_context(db, principal.tenant_id)
    started = time.perf_counter()
    result = run_benchmark(payload.seeds)
    runs = result.pop("runs")
    row = BenchmarkRun(
        tenant_id=principal.tenant_id, benchmark_version=result["benchmark_version"],
        behavior_model_version=result["behavior_model_version"], seeds=result["seeds"],
        summary_json=json.dumps(result), runs_json=json.dumps(runs),
        duration_ms=int((time.perf_counter() - started) * 1000), created_by=principal.user_id,
    )
    db.add(row)
    db.flush()
    record_audit_event(db, tenant_id=principal.tenant_id, actor_id=principal.user_id, actor_role=principal.role.value,
                       action="validation.benchmark.run", resource_type="benchmark_run", resource_id=row.id,
                       details={"seeds": row.seeds, "version": row.benchmark_version, "runs": len(runs)})
    db.commit()
    return _summary(row)


@router.get("/{run_id}")
def get_run(run_id: str, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    row = db.scalars(select(BenchmarkRun).where(BenchmarkRun.id == run_id, BenchmarkRun.tenant_id == principal.tenant_id)).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Benchmark run not found.")
    return _summary(row, full=True)


@router.get("/{run_id}/export")
def export_run(run_id: str, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    data = get_run(run_id, principal, db)
    return Response(
        content=json.dumps(data, indent=2), media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="decoyntra-aab-{data["benchmark_version"]}-{run_id[:8]}.json"'},
    )
