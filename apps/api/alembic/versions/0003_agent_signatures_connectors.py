"""Offensive-AI-agent attribution columns and per-tenant live SIEM/TI connectors.

Idempotent on purpose: 0001 runs ``Base.metadata.create_all`` with the *current* models, so on a fresh database the
columns/table below already exist by the time this revision runs.
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

from app.db.models import IntegrationConnector

revision = "0003_agent_signatures_connectors"
down_revision = "0002_refresh_tokens"
branch_labels = None
depends_on = None

NEW_COLUMNS = {
    "deception_events": [sa.Column("signature_hits_json", sa.Text(), nullable=False, server_default="[]")],
    "sentinel_alerts": [
        sa.Column("agent_framework", sa.String(120), nullable=True),
        sa.Column("agent_attribution_json", sa.Text(), nullable=False, server_default="{}"),
    ],
}
INDEX = ("ix_sentinel_alerts_agent_framework", "sentinel_alerts", ["agent_framework"])


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    for table, columns in NEW_COLUMNS.items():
        existing = {c["name"] for c in insp.get_columns(table)}
        for col in columns:
            if col.name not in existing:
                op.add_column(table, col)
    if INDEX[0] not in {i["name"] for i in insp.get_indexes(INDEX[1])}:
        op.create_index(*INDEX)

    IntegrationConnector.__table__.create(bind=bind, checkfirst=True)
    if bind.dialect.name == "postgresql":
        table = "integration_connectors"
        bind.execute(text(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"))
        bind.execute(text(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY"))
        bind.execute(text(f"DROP POLICY IF EXISTS tenant_isolation_{table} ON {table}"))
        bind.execute(text(
            f"CREATE POLICY tenant_isolation_{table} ON {table} "
            f"USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))"
        ))


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        bind.execute(text("DROP POLICY IF EXISTS tenant_isolation_integration_connectors ON integration_connectors"))
    IntegrationConnector.__table__.drop(bind=bind, checkfirst=True)
    insp = sa.inspect(bind)
    if INDEX[0] in {i["name"] for i in insp.get_indexes(INDEX[1])}:
        op.drop_index(INDEX[0], table_name=INDEX[1])
    for table, columns in NEW_COLUMNS.items():
        existing = {c["name"] for c in insp.get_columns(table)}
        with op.batch_alter_table(table) as batch:  # SQLite needs table rebuild to drop columns
            for col in columns:
                if col.name in existing:
                    batch.drop_column(col.name)
