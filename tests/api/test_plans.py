from __future__ import annotations

import ast
import hashlib
import hmac
import json
import runpy
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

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


def test_catalogue_lists_free_and_pro_with_prices_in_cents(plain_client, monkeypatch):
    monkeypatch.delenv("STRIPE_SECRET_KEY", raising=False)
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


def test_clients_cannot_assign_their_own_plan(plain_client):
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


def test_subscription_tier_is_only_used_for_profile_and_billing():
    """Buying Bloodhound must not change access to analysis features."""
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
    assert {o.split(":")[0] for o in offenders} == {"routers/me.py", "routers/plans.py", "services/billing.py"}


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


@pytest.fixture
def stripe_api(monkeypatch):
    from services import billing

    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_fixture")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", "whsec_fixture")
    monkeypatch.setenv("STRIPE_BLOODHOUND_PRICE_ID", "price_fixture")
    monkeypatch.setenv("PSAT_PUBLIC_BASE_URL", "https://snif.example")
    api = Mock()
    monkeypatch.setattr(billing.stripe, "StripeClient", lambda *a, **kw: api)
    api.v1.prices.retrieve.return_value = SimpleNamespace(
        active=True,
        currency="usd",
        unit_amount=10000,
        transform_quantity=None,
        recurring=SimpleNamespace(interval="month", interval_count=1, usage_type="licensed"),
    )
    api.v1.customers.create.return_value = SimpleNamespace(id="cus_fixture")
    api.v1.checkout.sessions.create.return_value = SimpleNamespace(
        id="cs_fixture", url="https://checkout.stripe.com/test"
    )
    api.v1.checkout.sessions.retrieve.return_value = SimpleNamespace(
        status="open", url="https://checkout.stripe.com/test"
    )
    api.v1.subscriptions.list.return_value.auto_paging_iter.return_value = []
    api.v1.billing_portal.sessions.create.return_value = SimpleNamespace(url="https://billing.stripe.com/test")
    return api


def _subscriptions(api, *statuses):
    api.v1.subscriptions.list.return_value.auto_paging_iter.return_value = [SimpleNamespace(status=s) for s in statuses]


def _signed_event(client, customer="cus_fixture", *, signature=True, event_type="customer.subscription.updated"):
    t = str(int(time.time()))
    body = json.dumps(
        {
            "object": "event",
            "id": "evt_fixture",
            "type": event_type,
            "data": {"object": {"object": "subscription", "customer": customer, "status": "active"}},
        }
    )
    sig = hmac.new(b"whsec_fixture", f"{t}.{body}".encode(), hashlib.sha256).hexdigest()
    return client.post(
        "/api/billing/webhook",
        content=body,
        headers={
            "Content-Type": "application/json",
            "Stripe-Signature": f"t={t},v1={sig if signature else 'invalid'}",
        },
    )


def test_checkout_is_off_until_configured_and_previews_reject_live_keys(plain_client, stripe_api, monkeypatch):
    assert not plain_client.get("/api/plans").json()[1]["coming_soon"]
    monkeypatch.setenv("FLY_APP_NAME", "psat-pr-123")
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_live_fixture")
    assert plain_client.get("/api/plans").json()[1]["coming_soon"]
    monkeypatch.delenv("STRIPE_WEBHOOK_SECRET")
    assert plain_client.post("/api/billing/webhook").status_code == 503


@requires_postgres
def test_checkout_is_authenticated_bound_to_user_and_reused(client, db_session, stripe_api):
    path = "/api/me/billing/checkout"
    assert client.post(path, headers=SAME_ORIGIN).status_code == 401
    user = _sign_in(db_session, client, "checkout@example.com")
    assert client.post(path, headers={"Origin": "https://other.test"}).status_code == 403
    assert client.post(path, headers=SAME_ORIGIN).json() == {"url": "https://checkout.stripe.com/test"}
    assert client.post(path, headers=SAME_ORIGIN).json() == {"url": "https://checkout.stripe.com/test"}
    params = stripe_api.v1.checkout.sessions.create.call_args.args[0]
    assert (params["customer"], params["client_reference_id"], params["mode"]) == (
        "cus_fixture",
        str(user.id),
        "subscription",
    )
    assert params["line_items"] == [{"price": "price_fixture", "quantity": 1}]
    assert params["success_url"] == "https://snif.example/account/plan?billing=success"
    assert stripe_api.v1.checkout.sessions.create.call_count == stripe_api.v1.customers.create.call_count == 1
    assert client.get("/api/me").json()["plan"] == "free"
    stripe_api.v1.checkout.sessions.retrieve.return_value = SimpleNamespace(status="expired")
    assert client.post(path, headers=SAME_ORIGIN).status_code == 200
    assert (
        stripe_api.v1.checkout.sessions.create.call_args_list[0].kwargs
        != stripe_api.v1.checkout.sessions.create.call_args_list[1].kwargs
    )


@requires_postgres
def test_webhook_reconciles_current_state_and_return_can_sync(client, db_session, stripe_api):
    _sign_in(db_session, client, "subscriber@example.com")
    assert client.post("/api/me/billing/checkout", headers=SAME_ORIGIN).status_code == 200
    _subscriptions(stripe_api, "active")
    assert _signed_event(client, signature=False).status_code == 400
    assert _signed_event(client, "cus_unknown").status_code == 200
    assert client.get("/api/me").json()["plan"] == "free"
    assert client.post("/api/me/billing/sync", headers=SAME_ORIGIN).json() == {"plan": "pro"}
    assert _signed_event(client).status_code == 200
    stripe_api.v1.subscriptions.list.assert_called_with(
        {"customer": "cus_fixture", "price": "price_fixture", "status": "all", "limit": 100}
    )
    assert client.post("/api/me/billing/portal", headers=SAME_ORIGIN).json() == {
        "url": "https://billing.stripe.com/test"
    }
    _subscriptions(stripe_api, "past_due")
    assert client.post("/api/me/billing/checkout", headers=SAME_ORIGIN).json() == {
        "url": "https://billing.stripe.com/test"
    }
    assert client.get("/api/me").json()["plan"] == "free"
    _subscriptions(stripe_api, "active")
    assert _signed_event(client, event_type="customer.subscription.deleted").status_code == 200
    assert client.get("/api/me").json()["plan"] == "pro"
    _subscriptions(stripe_api)
    assert _signed_event(client).status_code == _signed_event(client).status_code == 200
    assert client.get("/api/me").json()["plan"] == "free"


@requires_postgres
def test_wrong_price_refuses_checkout(client, db_session, stripe_api):
    _sign_in(db_session, client, "price@example.com")
    stripe_api.v1.prices.retrieve.return_value.unit_amount = 100
    assert client.post("/api/me/billing/checkout", headers=SAME_ORIGIN).status_code == 503
    stripe_api.v1.checkout.sessions.create.assert_not_called()


@requires_postgres
def test_stripe_sdk_sends_a_recurring_checkout_and_refreshes_from_a_verified_event(client, db_session, monkeypatch):
    from urllib.parse import parse_qs

    import responses

    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_psat_fixture")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", "whsec_fixture")
    monkeypatch.setenv("STRIPE_BLOODHOUND_PRICE_ID", "price_sdk")
    monkeypatch.setenv("PSAT_PUBLIC_BASE_URL", "https://snif.example")
    _sign_in(db_session, client, "sdk@example.com")
    with responses.RequestsMock() as http:
        http.get(
            "https://api.stripe.com/v1/prices/price_sdk",
            json={
                "object": "price",
                "id": "price_sdk",
                "active": True,
                "currency": "usd",
                "unit_amount": 10000,
                "recurring": {"interval": "month", "interval_count": 1, "usage_type": "licensed"},
                "transform_quantity": None,
            },
        )
        http.post("https://api.stripe.com/v1/customers", json={"object": "customer", "id": "cus_fixture"})
        http.post(
            "https://api.stripe.com/v1/checkout/sessions",
            json={
                "object": "checkout.session",
                "id": "cs_fixture",
                "url": "https://checkout.stripe.com/c/pay/cs_fixture",
            },
        )
        assert client.post("/api/me/billing/checkout", headers=SAME_ORIGIN).json() == {
            "url": "https://checkout.stripe.com/c/pay/cs_fixture"
        }
        sent = http.calls[-1].request
        assert sent.headers["Idempotency-Key"]
        assert isinstance(sent.body, str)
        form = parse_qs(sent.body)
        assert form["mode"] == ["subscription"] and form["line_items[0][price]"] == ["price_sdk"]
        http.get(
            "https://api.stripe.com/v1/subscriptions",
            json={
                "object": "list",
                "data": [{"object": "subscription", "id": "sub_sdk", "status": "active"}],
                "has_more": False,
                "url": "/v1/subscriptions",
            },
        )
        assert _signed_event(client).status_code == 200
        assert client.get("/api/me").json()["plan"] == "pro"


def test_preview_return_origin_is_shared_by_checkout_and_portal(monkeypatch):
    from services.billing import site_url

    monkeypatch.setenv("PSAT_SITE_ORIGIN", "http://preview.flycast")
    monkeypatch.delenv("PSAT_PUBLIC_BASE_URL", raising=False)
    monkeypatch.setenv("STRIPE_RETURN_ORIGIN", "http://127.0.0.1:8080/")
    assert site_url() == "http://127.0.0.1:8080"
    monkeypatch.delenv("STRIPE_RETURN_ORIGIN")
    assert site_url() == "http://preview.flycast"
