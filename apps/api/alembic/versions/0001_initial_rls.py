"""Initial schema and PostgreSQL Row-Level Security policies."""

from alembic import op
from sqlalchemy import text

from app.db.models import Base

revision = "0001_initial_rls"
down_revision = None
branch_labels = None
depends_on = None

TENANT_SCOPED_TABLES = [
    "users",
    "deception_campaigns",
    "deception_assets",
    "deception_events",
    "sentinel_alerts",
    "defensive_recommendations",
    "ai_execution_logs",
    "audit_logs",
    "twin_nodes",
    "twin_edges",
    "exposure_findings",
    "threat_indicators",
    "validation_runs",
    "research_experiments",
]


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)

    if bind.dialect.name == "postgresql":
        for table in TENANT_SCOPED_TABLES:
            bind.execute(text(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"))
            bind.execute(text(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY"))
            bind.execute(
                text(
                    f"CREATE POLICY tenant_isolation_{table} ON {table} "
                    f"USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))"
                )
            )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in TENANT_SCOPED_TABLES:
            bind.execute(text(f"DROP POLICY IF EXISTS tenant_isolation_{table} ON {table}"))
    Base.metadata.drop_all(bind=bind)
