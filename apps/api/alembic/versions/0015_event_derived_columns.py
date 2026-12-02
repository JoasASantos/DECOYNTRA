"""Derived, indexed event columns for SQL aggregation, measurement cache, and backfill of existing events."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.orm import Session

from app.db.models import DeceptionEventRecord, SentinelAlert

revision = "0015_event_derived_columns"
down_revision = "0014_sensors"
branch_labels = None
depends_on = None

EVENT_COLUMNS = [
    sa.Column("derived_version", sa.Integer(), nullable=False, server_default="0"),
    sa.Column("ca_engaged", sa.Boolean(), nullable=False, server_default=sa.false()),
    sa.Column("ca_delay_ms", sa.Integer(), nullable=False, server_default="0"),
    sa.Column("ca_maze", sa.Boolean(), nullable=False, server_default=sa.false()),
    sa.Column("ca_followed", sa.Boolean(), nullable=False, server_default=sa.false()),
    sa.Column("ca_canaries", sa.Integer(), nullable=False, server_default="0"),
    sa.Column("canary_reused", sa.Boolean(), nullable=False, server_default=sa.false()),
    sa.Column("best_tier", sa.String(4), nullable=True),
    sa.Column("ai_kind", sa.String(8), nullable=True),
    sa.Column("ai_method", sa.String(64), nullable=True),
    sa.Column("ai_label", sa.String(64), nullable=True),
    sa.Column("ai_client", sa.String(80), nullable=True),
    sa.Column("req_path", sa.String(255), nullable=True),
]


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    have = {c["name"] for c in insp.get_columns("deception_events")}
    for col in EVENT_COLUMNS:
        if col.name not in have:  # 0001 runs create_all, so a fresh database already has them
            op.add_column("deception_events", col.copy())
    if "measurement_json" not in {c["name"] for c in insp.get_columns("deception_adaptations")}:
        op.add_column("deception_adaptations", sa.Column("measurement_json", sa.Text(), nullable=True))
    for index in list(DeceptionEventRecord.__table__.indexes) + list(SentinelAlert.__table__.indexes):
        if index.name and index.name.startswith(("ix_events_", "ix_alerts_")):
            index.create(bind=bind, checkfirst=True)
    from app.services.event_derive import backfill

    with Session(bind=bind) as db:  # runs as the owner, across tenants
        backfill(db)
        db.flush()


def downgrade() -> None:
    bind = op.get_bind()
    for name in ("ix_events_tenant_asset_time", "ix_events_tenant_session_time", "ix_events_tenant_time",
                 "ix_events_tenant_ai", "ix_events_tenant_engaged"):
        op.drop_index(name, table_name="deception_events", if_exists=True)
    op.drop_index("ix_alerts_tenant_asset_time", table_name="sentinel_alerts", if_exists=True)
    have = {c["name"] for c in sa.inspect(bind).get_columns("deception_events")}
    with op.batch_alter_table("deception_events") as batch:
        for col in reversed(EVENT_COLUMNS):
            if col.name in have:
                batch.drop_column(col.name)
    with op.batch_alter_table("deception_adaptations") as batch:
        batch.drop_column("measurement_json")
