"""Template studio (custom versioned templates) and campaign manager fields."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

from app.db.models import DeceptionCampaign, DeceptionTemplateRecord, DeceptionTemplateVersion

revision = "0019_templates_campaigns"
down_revision = "0018_containment"
branch_labels = None
depends_on = None

TABLES = [DeceptionTemplateRecord.__table__, DeceptionTemplateVersion.__table__]
CAMPAIGN_COLUMNS = ["goals_json", "scope_json", "success_criteria_json", "owner", "starts_at", "ends_at", "launched_at",
                    "paused_asset_ids_json", "closed_at", "closed_by", "closing_note", "final_report_json"]


def upgrade() -> None:
    bind = op.get_bind()
    existing = {c["name"] for c in sa.inspect(bind).get_columns("deception_campaigns")}
    for name in CAMPAIGN_COLUMNS:
        if name not in existing:  # 0001 runs create_all, so a fresh database already has them
            op.add_column("deception_campaigns", DeceptionCampaign.__table__.c[name].copy())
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
    with op.batch_alter_table("deception_campaigns") as batch:
        for name in reversed(CAMPAIGN_COLUMNS):
            batch.drop_column(name)
