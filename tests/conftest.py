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


@pytest.fixture()
def test_client(tmp_path):
    db_file = tmp_path / "test_suite.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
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
        yield client, TestingSession
    app.dependency_overrides.clear()
