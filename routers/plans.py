"""Plan catalogue, signed-in billing actions, and Stripe's signed event endpoint."""

from __future__ import annotations

import os
import uuid
from collections.abc import Callable

import stripe
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from db.models import User
from routers import deps
from services import billing
from services.plans import PLANS

router = APIRouter()


@router.get("/api/plans")
def list_plans() -> list[dict]:
    return [{**plan.as_dict(), "coming_soon": bool(plan.price_cents) and not billing.configured()} for plan in PLANS]


def _account_action(user_id: uuid.UUID, action: Callable[[User, stripe.StripeClient], str]) -> str:
    api = billing.client()
    try:
        with deps.SessionLocal() as session:
            user = session.scalar(select(User).where(User.id == user_id).with_for_update())
            if user is None:
                raise HTTPException(401, "Sign in required")
            result = action(user, api)
            session.commit()
            return result
    except stripe.StripeError:
        raise HTTPException(502, "Stripe is temporarily unavailable. Please try again.") from None


@router.post("/api/me/billing/checkout")
def start_checkout(user: User = Depends(deps.require_user)) -> dict:
    return {"url": _account_action(user.id, billing.checkout)}


@router.post("/api/me/billing/portal")
def open_portal(user: User = Depends(deps.require_user)) -> dict:
    return {"url": _account_action(user.id, billing.portal)}


@router.post("/api/me/billing/sync")
def sync_billing(user: User = Depends(deps.require_user)) -> dict:
    def sync(account: User, api: stripe.StripeClient) -> str:
        billing.sync_plan(account, api)
        return account.plan

    return {"plan": _account_action(user.id, sync)}


def _apply_event(customer_id: str) -> None:
    try:
        with deps.SessionLocal() as session:
            billing.sync_customer(session, customer_id, billing.client())
    except stripe.StripeError:
        raise HTTPException(502, "Stripe subscription lookup failed.") from None


@router.post("/api/billing/webhook")
async def stripe_webhook(request: Request) -> dict:
    if not billing.configured():
        raise HTTPException(503, "Billing is currently unavailable.")
    try:
        event = stripe.Webhook.construct_event(
            await request.body(), request.headers.get("stripe-signature", ""), os.environ["STRIPE_WEBHOOK_SECRET"]
        )
    except (ValueError, stripe.SignatureVerificationError):
        raise HTTPException(400, "Invalid Stripe webhook.") from None

    if event.type in {
        "customer.subscription.created",
        "customer.subscription.updated",
        "customer.subscription.deleted",
    }:
        await run_in_threadpool(_apply_event, event.data.object.customer)
    return {"received": True}
