"""Durable outbox for connector deliveries (retries with backoff, dead-letter)."""

from alembic import op
from sqlalchemy import text

from app.db.models import ConnectorDelivery

revision = "0004_connector_outbox"
down_revision = "0003_agent_signatures_connectors"
branch_labels = None
depends_on = None

TABLE = "connector_deliveries"


def upgrade() -> None:
    bind = op.get_bind()
    ConnectorDelivery.__table__.create(bind=bind, checkfirst=True)
    if bind.dialect.name == "postgresql":
        bind.execute(text(f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY"))
        bind.execute(text(f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY"))
        bind.execute(text(f"DROP POLICY IF EXISTS tenant_isolation_{TABLE} ON {TABLE}"))
        bind.execute(text(
            f"CREATE POLICY tenant_isolation_{TABLE} ON {TABLE} "
            f"USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))"
        ))


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        bind.execute(text(f"DROP POLICY IF EXISTS tenant_isolation_{TABLE} ON {TABLE}"))
    ConnectorDelivery.__table__.drop(bind=bind, checkfirst=True)
