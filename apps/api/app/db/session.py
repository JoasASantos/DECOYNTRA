"""Database engine, session generator, and PostgreSQL RLS tenant context helper."""

from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import event, create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.db.models import Base


def create_db_engine(database_url: str | None = None):
    url = database_url or settings.database_url
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, pool_pre_ping=True, connect_args=connect_args)


engine = create_db_engine()
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)


def init_db(target_engine=None) -> None:
    bind = target_engine or engine
    if bind.dialect.name == "postgresql":
        _check_postgres_role(bind)
        return  # PostgreSQL schema and RLS policies come from Alembic migrations only
    Base.metadata.create_all(bind=bind)
    if bind.dialect.name == "sqlite":
        _add_missing_sqlite_columns(bind)


class InsecureDatabaseRole(RuntimeError):
    pass


def _check_postgres_role(bind) -> None:
    """Refuse to serve production traffic as a role that ignores Row-Level Security, or without the migrated schema."""
    import logging

    from app.core.config import settings

    log = logging.getLogger("decoyntra.db")
    with bind.connect() as c:
        bypass = c.execute(text("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user")).scalar()
        migrated = c.execute(text("SELECT to_regclass('public.alembic_version') IS NOT NULL")).scalar()
    problems = []
    if bypass:
        problems.append("the database role is a superuser or has BYPASSRLS, so tenant isolation policies are ignored")
    if not migrated:
        problems.append("the schema was not created by Alembic, so no Row-Level Security policies exist")
    if not problems:
        return
    message = "Unsafe PostgreSQL setup: " + "; ".join(problems) + ". Connect as decoyntra_app after `alembic upgrade head`."
    if settings.decoyntra_env == "production":
        raise InsecureDatabaseRole(message)
    log.warning(message)


def _add_missing_sqlite_columns(bind) -> None:
    """Local SQLite databases are created with create_all, not Alembic, so new columns on old tables are added here.

    Only columns that are nullable or have a server default can be added this way; PostgreSQL uses migrations.
    """
    from sqlalchemy import inspect

    insp = inspect(bind)
    with bind.begin() as conn:
        for table in Base.metadata.sorted_tables:
            if not insp.has_table(table.name):
                continue
            have = {c["name"] for c in insp.get_columns(table.name)}
            for col in table.columns:
                if col.name in have or not (col.nullable or col.server_default is not None):
                    continue
                ddl = f'ALTER TABLE "{table.name}" ADD COLUMN "{col.name}" {col.type.compile(dialect=bind.dialect)}'
                if col.server_default is not None:
                    arg = col.server_default.arg
                    ddl += f" DEFAULT '{arg}'" if isinstance(arg, str) else f" DEFAULT {arg.compile(dialect=bind.dialect)}"
                conn.execute(text(ddl))
            for index in table.indexes:
                index.create(bind=conn, checkfirst=True)


def set_tenant_rls_context(db: Session, tenant_id: str) -> None:
    """Scope this session to one tenant for PostgreSQL Row-Level Security.

    The setting is transaction-local (it can never leak to another request through the pool), so it is remembered on
    the session and re-applied at the start of every transaction, including the ones that follow a commit.
    """
    db.info["tenant_id"] = tenant_id
    if db.bind and db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": tenant_id})


def allow_auth_lookup(db: Session) -> None:
    """Let this session read user rows across tenants, for login and token refresh only (policy users_auth_lookup)."""
    db.info["auth_lookup"] = True
    if db.bind and db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT set_config('app.auth_lookup', 'on', true)"))


def end_auth_lookup(db: Session) -> None:
    db.info.pop("auth_lookup", None)
    if db.bind and db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT set_config('app.auth_lookup', 'off', true)"))


@event.listens_for(Session, "after_begin")
def _reapply_rls_context(session: Session, _transaction, connection) -> None:
    if connection.dialect.name != "postgresql":
        return
    if session.info.get("tenant_id"):
        connection.execute(text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": session.info["tenant_id"]})
    if session.info.get("auth_lookup"):
        connection.execute(text("SELECT set_config('app.auth_lookup', 'on', true)"))


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
