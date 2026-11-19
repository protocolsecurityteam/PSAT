"""The public plan catalogue. Read-only on purpose: there is no payment flow, so no route changes a user's plan."""

from __future__ import annotations

from fastapi import APIRouter

from services.plans import PLANS

router = APIRouter()


@router.get("/api/plans")
def list_plans() -> list[dict]:
    return [plan.as_dict() for plan in PLANS]
