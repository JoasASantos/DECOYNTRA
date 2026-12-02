"""Least-privilege runtime role: the API connects as a role that cannot bypass RLS and cannot change the schema.

Migrations run as the schema owner. The API's role (DECOYNTRA_APP_ROLE, default ``decoyntra_app``) only gets data
access. A superuser or the table owner with BYPASSRLS would silently ignore every tenant policy, so production must
not connect as either. Create the role first (infrastructure/postgres/app-role.sql); if it does not exist this
migration does nothing.
"""

import os

from alembic import op
from sqlalchemy import text

revision = "0013_app_role_grants"
down_revision = "0012_learning"
branch_labels = None
depends_on = None


def _role() -> str:
    role = os.getenv("DECOYNTRA_APP_ROLE", "decoyntra_app")
    if not role.replace("_", "").isalnum():
        raise ValueError("DECOYNTRA_APP_ROLE must be a plain identifier")
    return role


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    # Login and token refresh must find a user before the tenant is known: a read-only policy, enabled only when
    # the code explicitly turns on app.auth_lookup for that transaction (app.db.session.allow_auth_lookup).
    bind.execute(text("DROP POLICY IF EXISTS users_auth_lookup ON users"))
    bind.execute(text("CREATE POLICY users_auth_lookup ON users FOR SELECT "
                      "USING (current_setting('app.auth_lookup', true) = 'on')"))
    # refresh_tokens carried tenant_id without RLS: isolate it, with the same read-only lookup for token refresh.
    bind.execute(text("ALTER TABLE refresh_tokens ENABLE ROW LEVEL SECURITY"))
    bind.execute(text("ALTER TABLE refresh_tokens FORCE ROW LEVEL SECURITY"))
    bind.execute(text("DROP POLICY IF EXISTS tenant_isolation_refresh_tokens ON refresh_tokens"))
    bind.execute(text("CREATE POLICY tenant_isolation_refresh_tokens ON refresh_tokens "
                      "USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))"))
    bind.execute(text("DROP POLICY IF EXISTS refresh_tokens_auth_lookup ON refresh_tokens"))
    bind.execute(text("CREATE POLICY refresh_tokens_auth_lookup ON refresh_tokens FOR SELECT "
                      "USING (current_setting('app.auth_lookup', true) = 'on')"))
    role = _role()
    if not bind.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}).scalar():
        return
    for stmt in (
        f"GRANT USAGE ON SCHEMA public TO {role}",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role}",
        f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role}",
        f"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {role}",
        f"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO {role}",
        f"REVOKE ALL ON TABLE alembic_version FROM {role}",
        f"GRANT SELECT ON TABLE alembic_version TO {role}",
    ):
        bind.execute(text(stmt))


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    bind.execute(text("DROP POLICY IF EXISTS users_auth_lookup ON users"))
    for policy in ("tenant_isolation_refresh_tokens", "refresh_tokens_auth_lookup"):
        bind.execute(text(f"DROP POLICY IF EXISTS {policy} ON refresh_tokens"))
    bind.execute(text("ALTER TABLE refresh_tokens NO FORCE ROW LEVEL SECURITY"))
    bind.execute(text("ALTER TABLE refresh_tokens DISABLE ROW LEVEL SECURITY"))
    role = _role()
    if bind.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}).scalar():
        bind.execute(text(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {role}"))
        bind.execute(text(f"ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM {role}"))
