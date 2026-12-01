"""Honeytoken manager: typed tokens on canary_tokens, plus credential fingerprints."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

from app.db.models import HoneytokenFingerprint

revision = "0011_honeytokens"
down_revision = "0010_inventory"
branch_labels = None
depends_on = None

COLUMNS = [
    sa.Column("kind", sa.String(24), nullable=False, server_default="canary"),
    sa.Column("fields_json", sa.Text(), nullable=False, server_default="{}"),
    sa.Column("planted_in", sa.String(255), nullable=False, server_default=""),
    sa.Column("inventory_asset_id", sa.String(36), nullable=True),
    sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("created_by", sa.String(36), nullable=True),
]


def upgrade() -> None:
    bind = op.get_bind()
    existing = {c["name"] for c in sa.inspect(bind).get_columns("canary_tokens")}
    for col in COLUMNS:
        if col.name not in existing:  # 0001 runs create_all, so a fresh database already has them
            op.add_column("canary_tokens", col.copy())
    table = HoneytokenFingerprint.__table__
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
    table = HoneytokenFingerprint.__table__
    if bind.dialect.name == "postgresql":
        bind.execute(text(f"DROP POLICY IF EXISTS tenant_isolation_{table.name} ON {table.name}"))
    table.drop(bind=bind, checkfirst=True)
    existing = {c["name"] for c in sa.inspect(bind).get_columns("canary_tokens")}
    with op.batch_alter_table("canary_tokens") as batch:
        for col in reversed(COLUMNS):
            if col.name in existing:
                batch.drop_column(col.name)
