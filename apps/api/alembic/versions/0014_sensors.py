"""Per-sensor identity: enrolled sensors with their own signing secret, bound to one tenant."""

from alembic import op
from sqlalchemy import text

from app.db.models import Sensor

revision = "0014_sensors"
down_revision = "0013_app_role_grants"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Sensor.__table__.create(bind=bind, checkfirst=True)
    if bind.dialect.name == "postgresql":
        bind.execute(text("ALTER TABLE sensors ENABLE ROW LEVEL SECURITY"))
        bind.execute(text("ALTER TABLE sensors FORCE ROW LEVEL SECURITY"))
        bind.execute(text("DROP POLICY IF EXISTS tenant_isolation_sensors ON sensors"))
        bind.execute(text("CREATE POLICY tenant_isolation_sensors ON sensors "
                          "USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))"))
        # Ingest authenticates a sensor before the tenant is known (read-only, same switch as login).
        bind.execute(text("DROP POLICY IF EXISTS sensors_auth_lookup ON sensors"))
        bind.execute(text("CREATE POLICY sensors_auth_lookup ON sensors FOR SELECT "
                          "USING (current_setting('app.auth_lookup', true) = 'on')"))


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for p in ("tenant_isolation_sensors", "sensors_auth_lookup"):
            bind.execute(text(f"DROP POLICY IF EXISTS {p} ON sensors"))
    Sensor.__table__.drop(bind=bind, checkfirst=True)
