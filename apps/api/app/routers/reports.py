"""Reports: executive report (JSON or PDF via Typst), CSV exports, schedules and stored runs."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import IntegrationConnector, ReportRun, ReportSchedule
from app.db.session import get_db, set_tenant_rls_context
from app.services import report_schedules as sched
from app.services import reports as svc
from app.services.audit import record_audit_event

router = APIRouter(prefix="/reports", tags=["Reports"])
WRITE = (Role.ADMINISTRATOR, Role.OPERATOR)


def _audit(db: Session, p: Principal, action: str, rid: str, details: dict) -> None:
    record_audit_event(db, tenant_id=p.tenant_id, actor_id=p.user_id, actor_role=p.role.value, action=action,
                       resource_type="report", resource_id=rid, details=details)


def _pdf_response(pdf: bytes, name: str) -> Response:
    return Response(content=pdf, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/capabilities")
def capabilities(principal: Principal = Depends(get_current_principal)):
    return {"pdf": svc.typst_binary() is not None, "datasets": list(svc.DATASETS), "cadences": list(sched.CADENCE)}


@router.get("/executive")
def executive(days: int = Query(default=30, ge=1, le=365), format: Literal["json", "pdf"] = "json",
              principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    data = svc.build_executive(db, principal.tenant_id, days)
    if format == "json":
        return data
    try:
        pdf = svc.render_pdf(data)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    _audit(db, principal, "report.exported", principal.tenant_id, {"format": "pdf", "days": days})
    db.commit()
    return _pdf_response(pdf, f"decoyntra-report-{datetime.now(timezone.utc):%Y%m%d}-{days}d.pdf")


@router.get("/export/{dataset}")
def export_csv(dataset: str, days: int = Query(default=30, ge=1, le=365),
               principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    try:
        body = svc.csv_dataset(db, principal.tenant_id, dataset, days)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _audit(db, principal, "report.exported", principal.tenant_id, {"format": "csv", "dataset": dataset, "days": days})
    db.commit()
    return Response(content=body, media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="decoyntra-{dataset}-{days}d.csv"'})


class ScheduleIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    cadence: Literal["weekly", "monthly"] = "weekly"
    period_days: int = Field(default=7, ge=1, le=365)
    connector_ids: list[str] = Field(default_factory=list, max_length=10)
    first_run_at: datetime | None = None


def _ser_schedule(s: ReportSchedule) -> dict:
    return {"id": s.id, "name": s.name, "cadence": s.cadence, "period_days": s.period_days, "enabled": s.enabled,
            "connector_ids": json.loads(s.connector_ids_json), "next_run_at": sched._utc(s.next_run_at).isoformat(),
            "last_run_at": sched._utc(s.last_run_at).isoformat() if s.last_run_at else None}


def _ser_run(r: ReportRun) -> dict:
    data = json.loads(r.data_json)
    return {"id": r.id, "schedule_id": r.schedule_id, "period_days": r.period_days, "created_at": sched._utc(r.created_at).isoformat(),
            "has_pdf": r.pdf is not None, "error": r.error, "headline": data.get("headline"), "delivered": json.loads(r.delivered_json)}


@router.get("/schedules")
def list_schedules(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    rows = db.scalars(select(ReportSchedule).where(ReportSchedule.tenant_id == principal.tenant_id).order_by(ReportSchedule.created_at)).all()
    runs = db.scalars(select(ReportRun).where(ReportRun.tenant_id == principal.tenant_id).order_by(desc(ReportRun.created_at)).limit(20)).all()
    return {"schedules": [_ser_schedule(s) for s in rows], "runs": [_ser_run(r) for r in runs]}


@router.post("/schedules", status_code=status.HTTP_201_CREATED)
def create_schedule(payload: ScheduleIn, principal: Principal = Depends(require_roles(*WRITE)), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    known = set(db.scalars(select(IntegrationConnector.id).where(IntegrationConnector.tenant_id == principal.tenant_id)).all())
    unknown = [c for c in payload.connector_ids if c not in known]
    if unknown:
        raise HTTPException(status_code=404, detail=f"Unknown connectors: {', '.join(unknown)}")
    first = payload.first_run_at or (datetime.now(timezone.utc) + sched.CADENCE[payload.cadence])
    s = ReportSchedule(tenant_id=principal.tenant_id, name=payload.name.strip(), cadence=payload.cadence,
                       period_days=payload.period_days, connector_ids_json=json.dumps(payload.connector_ids),
                       next_run_at=first if first.tzinfo else first.replace(tzinfo=timezone.utc), created_by=principal.user_id)
    db.add(s)
    db.flush()
    _audit(db, principal, "report.schedule.created", s.id, {"name": s.name, "cadence": s.cadence})
    db.commit()
    return _ser_schedule(s)


@router.delete("/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_schedule(schedule_id: str, principal: Principal = Depends(require_roles(*WRITE)), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    s = db.scalars(select(ReportSchedule).where(ReportSchedule.id == schedule_id, ReportSchedule.tenant_id == principal.tenant_id)).first()
    if s is None:
        raise HTTPException(status_code=404, detail="Schedule not found.")
    _audit(db, principal, "report.schedule.deleted", s.id, {"name": s.name})
    db.delete(s)
    db.commit()


@router.post("/schedules/{schedule_id}/run")
async def run_now(schedule_id: str, principal: Principal = Depends(require_roles(*WRITE)), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    s = db.scalars(select(ReportSchedule).where(ReportSchedule.id == schedule_id, ReportSchedule.tenant_id == principal.tenant_id)).first()
    if s is None:
        raise HTTPException(status_code=404, detail="Schedule not found.")
    run = sched.generate(db, principal.tenant_id, s.period_days, principal.user_id, s.id)
    await sched.deliver(db, run, s)
    db.commit()
    return _ser_run(run)


@router.get("/runs/{run_id}/pdf")
def download_run(run_id: str, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    r = db.scalars(select(ReportRun).where(ReportRun.id == run_id, ReportRun.tenant_id == principal.tenant_id)).first()
    if r is None or r.pdf is None:
        raise HTTPException(status_code=404, detail="No PDF for this report.")
    return _pdf_response(r.pdf, f"decoyntra-report-{sched._utc(r.created_at):%Y%m%d}-{r.period_days}d.pdf")
