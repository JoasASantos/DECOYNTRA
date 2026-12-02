"""Shared pytest fixtures for DECOYNTRA test suites."""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for rel in (
    "apps/api",
    "apps/worker",
    "services/deception-runtime",
    "services/deployment-controller",
    "packages/event-schema",
    "packages/policy-engine",
    "packages/deception-sdk",
    "packages/integration-sdk",
    "packages/agent-signatures",
    "modules",
):
    p = str(ROOT / rel)
    if p not in sys.path:
        sys.path.insert(0, p)

os.environ.setdefault("DECOYNTRA_ENV", "test")
os.environ.setdefault("DATABASE_URL", "sqlite:///./test_decoyntra.db")
os.environ.setdefault("JWT_SECRET_KEY", "test-jwt-secret-key-at-least-32-bytes-long")
os.environ.setdefault("SENSOR_SHARED_SECRET", "test-sensor-shared-secret")
os.environ.setdefault("CONTROLLER_TOKEN", "test-controller-token")

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.security import rate_limiter
from app.db.models import Base
from app.db.session import get_db
from app.main import app


# Postgres mode (scripts/test_postgres.sh): migrations as the owner, the API as a role that cannot bypass RLS.
PG_OWNER_URL = os.getenv("TEST_PG_OWNER_URL")
PG_APP_URL = os.getenv("TEST_PG_APP_URL")


@pytest.fixture(scope="session")
def pg_engines():
    if not PG_OWNER_URL:
        yield None
        return
    import subprocess

    from sqlalchemy import text

    owner = create_engine(PG_OWNER_URL, pool_pre_ping=True)
    with owner.begin() as c:
        c.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
        c.execute(text("CREATE SCHEMA public"))
    env = {**os.environ, "DATABASE_URL": PG_OWNER_URL, "PYTHONPATH": os.pathsep.join(sys.path)}
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=ROOT / "apps/api", env=env, check=True,
                   capture_output=True)
    app_engine = create_engine(PG_APP_URL, pool_pre_ping=True)
    with app_engine.connect() as c:
        assert c.execute(text("SELECT rolbypassrls OR rolsuper FROM pg_roles WHERE rolname = current_user")).scalar() is False, \
            "the API test role must not bypass RLS"
    yield owner, app_engine
    app_engine.dispose()
    owner.dispose()


@pytest.fixture()
def test_client(tmp_path, pg_engines):
    if pg_engines:
        from sqlalchemy import text

        owner, engine = pg_engines
        with owner.begin() as c:
            names = [t.name for t in Base.metadata.sorted_tables]
            c.execute(text("TRUNCATE " + ", ".join(f'"{n}"' for n in names) + " RESTART IDENTITY CASCADE"))
        from app.services import learning as _learning

        _learning._ACTIVE.clear()
        # Tests edit rows directly (backdating, setup) as the owner; the API itself only ever uses the app role.
        TestingSession = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
        OwnerSession = sessionmaker(bind=owner, autocommit=False, autoflush=False, expire_on_commit=False)
    else:
        db_file = tmp_path / "test_suite.db"
        engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
        TestingSession = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
        OwnerSession = TestingSession
        Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    rate_limiter._hits.clear()
    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield client, OwnerSession
    app.dependency_overrides.clear()
