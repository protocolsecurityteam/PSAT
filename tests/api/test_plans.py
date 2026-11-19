from __future__ import annotations

import ast
import runpy
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.routing import APIRoute
from sqlalchemy import text

from tests.conftest import requires_postgres

SAME_ORIGIN = {"Origin": "http://testserver"}


@pytest.fixture()
def plain_client():
    from fastapi.testclient import TestClient

    import api

    return TestClient(api.app)


def test_catalogue_lists_free_and_pro_with_prices_in_cents(plain_client):
    resp = plain_client.get("/api/plans")
    assert resp.status_code == 200
    plans = {p["id"]: p for p in resp.json()}
    assert list(plans) == ["free", "pro"]
    for plan in plans.values():
        assert set(plan) == {
            "id",
            "name",
            "description",
            "price_cents",
            "currency",
            "interval",
            "features",
            "coming_soon",
        }
        assert plan["features"] and all(isinstance(f, str) and f for f in plan["features"])
    assert (plans["free"]["price_cents"], plans["free"]["currency"], plans["free"]["interval"]) == (0, "USD", "month")
    assert (plans["pro"]["price_cents"], plans["pro"]["currency"], plans["pro"]["interval"]) == (10_000, "USD", "month")
    assert (plans["free"]["coming_soon"], plans["pro"]["coming_soon"]) == (False, True)


def test_catalogue_copy_uses_the_product_and_dog_names(plain_client):
    plans = {p["id"]: p for p in plain_client.get("/api/plans").json()}
    assert (plans["free"]["name"], plans["pro"]["name"]) == ("Pug", "Bloodhound")
    assert plans["free"]["description"] == "Everything snif does today, at no cost."
    assert plans["pro"]["description"] == "For teams who want to support snif's development."
    assert plans["pro"]["features"][0] == "Everything in Pug"
    text = repr(plans)
    assert "PSAT" not in text and "Free" not in text and "Pro" not in text


def test_catalogue_is_a_public_read_at_the_edge():
    from utils.edge import account_route, public_read

    assert public_read("GET", "/api/plans")
    assert not public_read("POST", "/api/plans")
    assert not account_route("/api/plans")


def test_no_route_can_change_a_plan(plain_client):
    import api

    plan_routes = [
        (method, r.path)
        for r in api.app.routes
        if isinstance(r, APIRoute) and "plan" in r.path.lower()
        for method in r.methods
    ]
    assert plan_routes == [("GET", "/api/plans")]
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        assert plain_client.request(method, "/api/plans", json={"plan": "pro"}).status_code == 405
        for path in ("/api/me", "/api/me/plan"):
            resp = plain_client.request(method, path, json={"plan": "pro"}, headers=SAME_ORIGIN)
            assert resp.status_code in {404, 405}, (method, path)


def test_nothing_but_the_profile_response_reads_a_users_plan():
    """Plans are display-only: any other ``<x>.plan`` attribute access could become a gate."""
    repo = Path(__file__).resolve().parents[2]
    offenders = []
    for path in repo.glob("**/*.py"):
        rel = path.relative_to(repo).as_posix()
        if rel.startswith((".venv/", "tests/", "site/", "node_modules/")):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        offenders += [
            f"{rel}:{node.lineno}" for node in ast.walk(tree) if isinstance(node, ast.Attribute) and node.attr == "plan"
        ]
    assert [o.split(":")[0] for o in offenders] == ["routers/me.py"]


@pytest.fixture()
def client(db_session):
    @contextmanager
    def fake_session_local():
        yield db_session

    with patch("routers.deps.SessionLocal", fake_session_local):
        from fastapi.testclient import TestClient

        import api

        yield TestClient(api.app)


def _sign_in(db_session, client, email):
    from services.auth.sessions import SESSION_COOKIE, create_session, upsert_neon_user

    user = upsert_neon_user(
        db_session, neon_auth_id=email, email=email, email_verified=True, display_name=None, avatar_url=None
    )
    token = create_session(db_session, user)
    db_session.commit()
    client.cookies.set(SESSION_COOKIE, token)
    return user


@requires_postgres
def test_new_user_is_on_the_free_plan(client, db_session, monkeypatch):
    monkeypatch.delenv("PSAT_ADMIN_EMAILS", raising=False)
    _sign_in(db_session, client, "plans-new@example.com")
    assert client.get("/api/me").json()["plan"] == "free"


@requires_postgres
def test_a_pro_row_reads_back_as_pro(client, db_session):
    user = _sign_in(db_session, client, "plans-pro@example.com")
    user.plan = "pro"
    db_session.commit()
    assert client.get("/api/me").json()["plan"] == "pro"


@requires_postgres
def test_unknown_plan_is_rejected_by_the_database(db_session):
    from sqlalchemy.exc import IntegrityError

    from db.models import User

    db_session.add(User(email="plans-bad@example.com", plan="gold"))
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()


@requires_postgres
def test_migration_puts_existing_users_on_free(db_session):
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    conn = db_session.connection()
    migration = runpy.run_path(str(Path(__file__).resolve().parents[2] / "alembic/versions/e4b7a2d91c06_user_plan.py"))
    ops = Operations(MigrationContext.configure(conn))
    migration["downgrade"].__globals__["op"] = ops
    migration["downgrade"]()
    conn.execute(text("INSERT INTO users (id, email) VALUES (gen_random_uuid(), 'plans-existing@example.com')"))
    migration["upgrade"]()
    plan = conn.execute(text("SELECT plan FROM users WHERE email = 'plans-existing@example.com'")).scalar_one()
    assert plan == "free"
