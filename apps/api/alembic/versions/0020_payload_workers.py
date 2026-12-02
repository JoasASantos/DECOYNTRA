"""Payload workers, honeypot diversion and the Cloudflare edge Worker.

- deception_events: which payload worker answered an event, and whether its session was held in the honeypot;
- edge_workers: edge Workers that divert recognised agents from a real site into a lure (tenant RLS).
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

from app.db.models import EdgeWorker

revision = "0020_payload_workers"
down_revision = "0019_templates_campaigns"
branch_labels = None
depends_on = None

COLUMNS = [
    sa.Column("ca_worker", sa.String(16), nullable=True),
    sa.Column("ca_diverted", sa.Boolean(), nullable=False, server_default=sa.false()),
]


def upgrade() -> None:
    bind = op.get_bind()
    have = {c["name"] for c in sa.inspect(bind).get_columns("deception_events")}
    for col in COLUMNS:
        if col.name not in have:
            op.add_column("deception_events", col.copy())
    # Older events are re-derived (DERIVED_VERSION 2) by the backfill that runs at startup.
    table = EdgeWorker.__table__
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
    if bind.dialect.name == "postgresql":
        bind.execute(text("DROP POLICY IF EXISTS tenant_isolation_edge_workers ON edge_workers"))
    EdgeWorker.__table__.drop(bind=bind, checkfirst=True)
    with op.batch_alter_table("deception_events") as batch:
        for col in reversed(COLUMNS):
            batch.drop_column(col.name)
