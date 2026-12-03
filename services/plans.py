"""Public subscription plan catalogue."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Literal

PlanId = Literal["free", "pro"]


@dataclass(frozen=True)
class Plan:
    id: PlanId
    name: str
    description: str
    price_cents: int
    currency: str
    interval: Literal["month"]
    features: tuple[str, ...]
    coming_soon: bool

    def as_dict(self) -> dict:
        return {**asdict(self), "features": list(self.features)}


BLOODHOUND = Plan(
    id="pro",
    name="Bloodhound",
    description="For teams who want to support snif's development.",
    price_cents=10_000,
    currency="USD",
    interval="month",
    features=("Everything in Pug",),
    coming_soon=False,
)

PLANS: tuple[Plan, ...] = (
    Plan(
        id="free",
        name="Pug",
        description="Everything snif does today, at no cost.",
        price_cents=0,
        currency="USD",
        interval="month",
        features=("Full access to all current features",),
        coming_soon=False,
    ),
    BLOODHOUND,
)
PLAN_IDS: tuple[str, ...] = tuple(p.id for p in PLANS)
DEFAULT_PLAN: PlanId = "free"
