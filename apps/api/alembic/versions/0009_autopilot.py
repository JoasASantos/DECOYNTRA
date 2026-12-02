"""Autopilot policy and decision log for adaptive deception."""

from alembic import op
from sqlalchemy import text

from app.db.models import AutopilotDecision, AutopilotPolicy

revision = "0009_autopilot"
down_revision = "0008_benchmark_runs"
branch_labels = None
depends_on = None

TABLES = [AutopilotPolicy.__table__, AutopilotDecision.__table__]


def upgrade() -> None:
    bind = op.get_bind()
    for table in TABLES:
        table.create(bind=bind, checkfirst=True)
        if bind.dialect.name == "postgresql":
            name = table.name
            bind.execute(text(f"ALTER TABLE {name} ENABLE ROW LEVEL SECURITY"))
            bind.execute(text(f"ALTER TABLE {name} FORCE ROW LEVEL SECURITY"))
            bind.execute(text(f"DROP POLICY IF EXISTS tenant_isolation_{name} ON {name}"))
            bind.execute(text(
                f"CREATE POLICY tenant_isolation_{name} ON {name} "
                f"USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))"
            ))


def downgrade() -> None:
    bind = op.get_bind()
    for table in reversed(TABLES):
        if bind.dialect.name == "postgresql":
            bind.execute(text(f"DROP POLICY IF EXISTS tenant_isolation_{table.name} ON {table.name}"))
        table.drop(bind=bind, checkfirst=True)
