"""The subscription plan catalogue. Display-only: no code may read a user's plan to allow or deny anything, and there
is no way for a client to change it (an operator sets ``users.plan`` directly in the database).
"""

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
    # Shown but not yet on sale; there is no checkout.
    coming_soon: bool

    def as_dict(self) -> dict:
        return {**asdict(self), "features": list(self.features)}


PLANS: tuple[Plan, ...] = (
    Plan(
        id="free",
        name="Free",
        description="Everything PSAT does today, at no cost.",
        price_cents=0,
        currency="USD",
        interval="month",
        features=("Full access to all current features",),
        coming_soon=False,
    ),
    Plan(
        id="pro",
        name="Pro",
        description="For teams who want to support PSAT's development.",
        price_cents=10_000,
        currency="USD",
        interval="month",
        features=("Everything in Free", "Pro benefits will be announced before Pro goes on sale"),
        coming_soon=True,
    ),
)
PLAN_IDS: tuple[str, ...] = tuple(p.id for p in PLANS)
DEFAULT_PLAN: PlanId = "free"
