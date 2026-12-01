"""Database engine, session generator, and PostgreSQL RLS tenant context helper."""

from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import create_engine, text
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
    Base.metadata.create_all(bind=bind)
    if bind.dialect.name == "sqlite":
        _add_missing_sqlite_columns(bind)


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
                    ddl += f" DEFAULT '{col.server_default.arg}'"
                conn.execute(text(ddl))


def set_tenant_rls_context(db: Session, tenant_id: str) -> None:
    """Bind PostgreSQL session variable for Row-Level Security when running on PostgreSQL."""
    if db.bind and db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": tenant_id})


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
