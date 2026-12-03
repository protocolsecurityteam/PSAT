"""Bloodhound subscriptions through Stripe-hosted Checkout and the customer portal."""

from __future__ import annotations

import os

import stripe
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from db.models import User
from services.plans import BLOODHOUND


def configured() -> bool:
    key = os.getenv("STRIPE_SECRET_KEY", "")
    preview = os.getenv("FLY_APP_NAME") not in (None, "", "psat")
    return bool(
        key
        and os.getenv("STRIPE_WEBHOOK_SECRET")
        and os.getenv("STRIPE_BLOODHOUND_PRICE_ID")
        and site_url()
        and not (preview and key.startswith(("sk_live_", "rk_live_")))
    )


def site_url() -> str:
    origin = (
        os.getenv("STRIPE_RETURN_ORIGIN")
        or os.getenv("PSAT_PUBLIC_BASE_URL")
        or os.getenv("PSAT_SITE_ORIGIN", "").split(",")[0]
    )
    return origin.strip().rstrip("/")


def client() -> stripe.StripeClient:
    if not configured():
        raise HTTPException(503, "Billing is currently unavailable.")
    return stripe.StripeClient(
        os.environ["STRIPE_SECRET_KEY"], http_client=stripe.RequestsClient(timeout=8), max_network_retries=1
    )


def sync_plan(user: User, api: stripe.StripeClient) -> bool:
    """Re-read current state while holding the user's row lock, including on duplicate or stale events."""
    if not user.stripe_customer_id:
        return False
    subscriptions = api.v1.subscriptions.list(
        {
            "customer": user.stripe_customer_id,
            "price": os.environ["STRIPE_BLOODHOUND_PRICE_ID"],
            "status": "all",
            "limit": 100,
        }
    )
    statuses = {s.status for s in subscriptions.auto_paging_iter()}
    user.plan = "pro" if statuses.intersection({"active", "trialing"}) else "free"
    return bool(statuses - {"canceled", "incomplete_expired"})


def portal(user: User, api: stripe.StripeClient) -> str:
    if not user.stripe_customer_id:
        raise HTTPException(409, "This account has no billing profile.")
    session = api.v1.billing_portal.sessions.create(
        {
            "customer": user.stripe_customer_id,
            "return_url": f"{site_url()}/account/plan?billing=portal",
        }
    )
    return session.url


def require_bloodhound_price(api: stripe.StripeClient, price_id: str) -> None:
    price = api.v1.prices.retrieve(price_id)
    recurring = price.recurring
    if not (
        price.active
        and price.currency == BLOODHOUND.currency.lower()
        and price.unit_amount == BLOODHOUND.price_cents
        and recurring
        and recurring.interval == BLOODHOUND.interval
        and recurring.interval_count == 1
        and recurring.usage_type == "licensed"
        and not price.transform_quantity
    ):
        raise HTTPException(503, "The configured Bloodhound price does not match the catalogue.")


def checkout(user: User, api: stripe.StripeClient) -> str:
    price_id = os.environ["STRIPE_BLOODHOUND_PRICE_ID"]
    previous = user.stripe_checkout_session_id
    # Read the session before the subscriptions: a concurrent completion must lead either to the
    # same session URL or to its existing subscription, never to a second purchase.
    existing = api.v1.checkout.sessions.retrieve(previous) if previous else None
    if user.stripe_customer_id and sync_plan(user, api):
        return portal(user, api)
    if user.plan == "pro":
        raise HTTPException(409, "Bloodhound is already your current plan.")

    require_bloodhound_price(api, price_id)

    if not user.stripe_customer_id:
        customer = api.v1.customers.create(
            {"metadata": {"snif_user_id": str(user.id)}}, options={"idempotency_key": f"snif-customer-{user.id}"}
        )
        user.stripe_customer_id = customer.id
    if existing and existing.status == "open" and existing.url:
        return existing.url
    # The previous session advances the key after expiry or cancellation. A lost response retries the same creation.
    session = api.v1.checkout.sessions.create(
        {
            "mode": "subscription",
            "customer": user.stripe_customer_id,
            "client_reference_id": str(user.id),
            "line_items": [{"price": price_id, "quantity": 1}],
            "success_url": f"{site_url()}/account/plan?billing=success",
            "cancel_url": f"{site_url()}/account/plan?billing=cancelled",
            "allowed_payment_method_types": ["card"],
            "adaptive_pricing": {"enabled": False},
        },
        options={"idempotency_key": f"snif-checkout-{user.id}-{previous or 'first'}-{price_id}"},
    )
    if not session.url:
        raise HTTPException(502, "Stripe did not return a checkout URL.")
    user.stripe_checkout_session_id = session.id
    return session.url


def sync_customer(db: Session, customer_id: str, api: stripe.StripeClient) -> None:
    user = db.scalar(select(User).where(User.stripe_customer_id == customer_id).with_for_update())
    if user is not None:
        sync_plan(user, api)
        db.commit()
