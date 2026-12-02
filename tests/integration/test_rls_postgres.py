"""Tenant isolation enforced by PostgreSQL itself (RLS), not only by application filters.

Runs only in Postgres mode (scripts/test_postgres.sh). Data for two tenants is created through the API, then the
database is queried directly with the API's own role to prove what any code path could and could not see or change.
"""

from uuid import uuid4

import pytest
from sqlalchemy import text

from tests.conftest import PG_OWNER_URL

pytestmark = pytest.mark.skipif(not PG_OWNER_URL, reason="needs PostgreSQL (scripts/test_postgres.sh)")
API = "/api/v1"
SENSOR = {"X-Sensor-Token": "test-sensor-shared-secret"}


def _tenant_tables(conn) -> list[str]:
    return [r[0] for r in conn.execute(text(
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'public' AND c.relkind = 'r' AND EXISTS (SELECT 1 FROM information_schema.columns col "
        "WHERE col.table_schema = 'public' AND col.table_name = c.relname AND col.column_name = 'tenant_id') ORDER BY 1"))]


def _populate(client, name):
    reg = client.post(f"{API}/auth/register", json={"tenant_name": name, "email": f"{uuid4().hex[:8]}@{name.lower()}.io",
                                                     "password": "RlsTenant!2026xx", "full_name": "SOC"}).json()
    h, tid = {"Authorization": f"Bearer {reg['access_token']}"}, reg["user"]["tenant_id"]
    lure = client.post(f"{API}/mirage/assets", headers=h, json={"name": f"{name} lure", "template_id": "tpl-rest-ledger-api"}).json()
    client.post(f"{API}/mirage/assets/{lure['id']}/deploy", headers=h)
    for i in range(4):
        client.post(f"{API}/ingest/events", headers=SENSOR, json={
            "tenant_id": tid, "sensor_id": "s1", "asset_id": lure["id"], "session_id": f"{name}-s", "event_action": "http_get_/x",
            "idempotency_key": f"{name}-{i}-{uuid4()}", "redacted_payload": {"method": "GET", "path": f"/admin/{i}"},
            "source_metadata": {"user_agent": "artex-pentest/1.0", "source_ip": "203.0.113.4"}})
    client.post(f"{API}/honeytokens", headers=h, json={"kind": "login", "label": "bait", "planted_in": "vault"})
    client.post(f"{API}/inventory", headers=h, json={"name": f"{name}-db", "kind": "database"})
    client.put(f"{API}/autopilot/policy", headers=h, json={"mode": "dry_run"})
    client.post(f"{API}/learning/datasets", headers=h)
    return h, tid, lure


@pytest.fixture()
def two_tenants(test_client, pg_engines):
    client, _ = test_client
    a, b = _populate(client, "Alpha"), _populate(client, "Bravo")
    owner, app_engine = pg_engines
    return client, owner, app_engine, a, b


def test_every_tenant_table_has_forced_rls_and_a_policy(two_tenants):
    _, owner, _, _, _ = two_tenants
    with owner.connect() as c:
        bad = c.execute(text(
            "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' "
            "AND c.relkind = 'r' AND EXISTS (SELECT 1 FROM information_schema.columns col WHERE col.table_schema = 'public' "
            "AND col.table_name = c.relname AND col.column_name = 'tenant_id') AND NOT (c.relrowsecurity AND c.relforcerowsecurity "
            "AND EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid))")).scalars().all()
    assert bad == [], f"tenant tables without forced RLS: {bad}"


def test_app_role_sees_only_its_tenant_and_nothing_without_context(two_tenants):
    _, owner, app_engine, (_, tid_a, _), (_, tid_b, _) = two_tenants
    with owner.connect() as c:
        tables = _tenant_tables(c)
        totals = {t: dict(c.execute(text(f'SELECT tenant_id, count(*) FROM "{t}" GROUP BY tenant_id')).all()) for t in tables}
    populated = [t for t in tables if totals[t].get(tid_a) and totals[t].get(tid_b)]
    assert len(populated) >= 12, f"isolation test needs data in both tenants; only {populated}"
    with app_engine.connect() as c:
        for t in tables:  # no tenant context: nothing at all
            assert c.execute(text(f'SELECT count(*) FROM "{t}"')).scalar() == 0, t
    with app_engine.connect() as c:
        with c.begin():
            c.execute(text("SELECT set_config('app.current_tenant_id', :t, true)"), {"t": tid_a})
            for t in tables:
                rows = dict(c.execute(text(f'SELECT tenant_id, count(*) FROM "{t}" GROUP BY tenant_id')).all())
                assert set(rows) <= {tid_a}, f"{t} leaked {set(rows) - {tid_a}}"
                assert rows.get(tid_a, 0) == totals[t].get(tid_a, 0), t


def test_app_role_cannot_write_into_or_change_another_tenant(two_tenants):
    _, _, app_engine, (_, tid_a, _), (_, tid_b, lure_b) = two_tenants
    with app_engine.connect() as c:
        with c.begin():
            c.execute(text("SELECT set_config('app.current_tenant_id', :t, true)"), {"t": tid_a})
            changed = c.execute(text("UPDATE deception_assets SET name = 'pwned' WHERE id = :id"), {"id": lure_b["id"]}).rowcount
            deleted = c.execute(text("DELETE FROM sentinel_alerts WHERE tenant_id = :t"), {"t": tid_b}).rowcount
            assert changed == 0 and deleted == 0
        with pytest.raises(Exception, match="row-level security"):
            with c.begin():
                c.execute(text("SELECT set_config('app.current_tenant_id', :t, true)"), {"t": tid_a})
                c.execute(text("INSERT INTO inventory_assets (id, tenant_id, key, name, kind, environment, zone, criticality, "
                               "internet_facing, owner, links_json, tags_json, sources_json, first_seen, last_seen) VALUES "
                               "(:id, :t, 'x', 'x', 'api', 'production', 'z', 'low', false, '', '[]', '[]', '[]', now(), now())"),
                          {"id": str(uuid4()), "t": tid_b})


def test_auth_lookup_reads_users_and_tokens_but_cannot_modify_them(two_tenants):
    _, _, app_engine, (_, tid_a, _), (_, tid_b, _) = two_tenants
    with app_engine.connect() as c:
        with c.begin():
            c.execute(text("SELECT set_config('app.auth_lookup', 'on', true)"))
            assert {r[0] for r in c.execute(text("SELECT DISTINCT tenant_id FROM users"))} == {tid_a, tid_b}
            assert c.execute(text("SELECT count(*) FROM refresh_tokens")).scalar() >= 2
            assert c.execute(text("UPDATE users SET full_name = 'x'")).rowcount == 0
            assert c.execute(text("SELECT count(*) FROM deception_assets")).scalar() == 0  # lookup never widens other tables


def test_api_role_cannot_change_schema_or_disable_rls(two_tenants):
    _, _, app_engine, _, _ = two_tenants
    for stmt in ("ALTER TABLE deception_assets DISABLE ROW LEVEL SECURITY", "DROP POLICY tenant_isolation_users ON users",
                 "CREATE TABLE evil (id int)"):
        with pytest.raises(Exception), app_engine.begin() as c:
            c.execute(text(stmt))


def test_login_and_refresh_still_work_under_rls(two_tenants):
    client, *_ = two_tenants
    email = f"{uuid4().hex[:8]}@login.io"
    reg = client.post(f"{API}/auth/register", json={"tenant_name": "Login Co", "email": email, "password": "LoginCo!2026xx", "full_name": "Ana Admin"})
    assert reg.status_code == 201, reg.text
    client.cookies.clear()
    r = client.post(f"{API}/auth/login", json={"email": email, "password": "LoginCo!2026xx"})
    assert r.status_code == 200, r.text
    assert r.json()["access_token"]
    refreshed = client.post(f"{API}/auth/refresh", json={"refresh_token": r.json()["refresh_token"]})
    assert refreshed.status_code == 200, ("refresh", refreshed.text)
    assert client.post(f"{API}/auth/refresh", json={"refresh_token": r.json()["refresh_token"]}).status_code == 401  # reuse


def test_background_jobs_work_per_tenant_under_rls(two_tenants, monkeypatch):
    """Pollers list tenants from the non-RLS tenants table, then work inside each tenant's context."""
    import asyncio

    from app.routers import mirage
    from app.services import aws_honeytokens, connector_dispatch, runtime_sync

    _, _, app_engine, (_, tid_a, lure_a), (_, tid_b, lure_b) = two_tenants
    pushed = []

    async def served():
        return []

    async def push(action, asset):
        pushed.append((asset.tenant_id, asset.id))
        return "healthy"

    monkeypatch.setattr(runtime_sync, "runtime_routes", served)
    monkeypatch.setattr(mirage, "_notify_deployment_controller", push)
    result = asyncio.run(runtime_sync.reconcile(app_engine))
    assert result["pushed"] == 2 and set(pushed) == {(tid_a, lure_a["id"]), (tid_b, lure_b["id"])}
    assert asyncio.run(connector_dispatch.process_due(app_engine)) == {"delivered": 0, "retrying": 0, "dead": 0}
    assert asyncio.run(aws_honeytokens.poll_all(app_engine))["errors"] == 0


def test_startup_refuses_a_role_that_bypasses_rls_in_production(pg_engines, monkeypatch):
    from app.core.config import settings
    from app.db.session import InsecureDatabaseRole, init_db

    owner, app_engine = pg_engines
    monkeypatch.setattr(settings, "decoyntra_env", "production")
    with pytest.raises(InsecureDatabaseRole, match="superuser or has BYPASSRLS"):
        init_db(owner)
    init_db(app_engine)  # the least-privilege role on a migrated schema is accepted
