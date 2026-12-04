"""Manage the Stripe sandbox subscription webhook owned by one PR preview."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess

import stripe

from deploy.preview.control import PreviewPlan, build_plan
from services.billing import require_bloodhound_price

EVENTS = ["customer.subscription.created", "customer.subscription.updated", "customer.subscription.deleted"]


def signing_secret_digest(app: str) -> str | None:
    raw = subprocess.check_output(["flyctl", "secrets", "list", "--json", "--app", app])
    for item in json.loads(raw):
        if item["name"].lstrip("*! ") == "STRIPE_WEBHOOK_SECRET":
            return item["digest"]
    return None


def stage_secret(app: str, value: str) -> None:
    if not re.fullmatch(r"whsec_[a-zA-Z0-9]+", value):
        raise ValueError("Unexpected Stripe signing secret format")
    subprocess.run(
        ["flyctl", "secrets", "import", "--stage", "--app", app],
        input=f"STRIPE_WEBHOOK_SECRET={value}\n",
        text=True,
        check=True,
        stdout=subprocess.DEVNULL,
    )


def reconcile(endpoints, plan: PreviewPlan, repository: str, *, remove: bool) -> None:
    url = f"https://{plan.app}.fly.dev/api/billing/webhook"
    owner = {"psat_repo": repository, "psat_app": plan.app}
    owned = [
        ep
        for ep in endpoints.list({"limit": 100}).auto_paging_iter()
        if ep.livemode is False
        and ep.url == url
        and all(k in ep.metadata and ep.metadata[k] == v for k, v in owner.items())
    ]
    digest = None if remove else signing_secret_digest(plan.app)
    retained = None
    for ep in owned:
        if (
            not remove
            and retained is None
            and digest
            and "fly_secret_digest" in ep.metadata
            and ep.metadata["fly_secret_digest"] == digest
        ):
            retained = ep
        else:
            # Also recovers an interruption between creating an endpoint and recording its staged secret.
            endpoints.delete(ep.id)
    if remove:
        return
    if retained:
        if retained.status != "enabled" or set(retained.enabled_events) != set(EVENTS):
            endpoints.update(retained.id, {"disabled": False, "enabled_events": EVENTS})
        print(f"Reused the Stripe sandbox webhook for {plan.app}")
        return
    created = endpoints.create({"url": url, "enabled_events": EVENTS, "metadata": owner})
    stage_secret(plan.app, created.secret)
    digest = signing_secret_digest(plan.app)
    if not digest:
        raise RuntimeError("Fly did not report the staged Stripe signing secret")
    endpoints.update(created.id, {"metadata": {"fly_secret_digest": digest}})


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["ensure", "remove"])
    args = parser.parse_args()
    key = os.environ["STRIPE_SECRET_KEY"]
    if not key.startswith(("sk_test_", "rk_test_")):
        raise SystemExit("Staging requires a Stripe sandbox API key")
    plan = build_plan(
        os.environ["PR_NUMBER"], os.environ["PSAT_STAGING_FLY_ORG"], os.environ["PSAT_PREVIEW_APP_PREFIX"]
    )
    api = stripe.StripeClient(key, http_client=stripe.RequestsClient(timeout=15), max_network_retries=2)
    try:
        if args.action == "ensure":
            require_bloodhound_price(api, os.environ["STRIPE_BLOODHOUND_PRICE_ID"])
        reconcile(api.v1.webhook_endpoints, plan, os.environ["GITHUB_REPOSITORY"], remove=args.action == "remove")
    except stripe.StripeError as exc:
        raise SystemExit(
            f"Stripe webhook API failed (HTTP {exc.http_status}, {exc.code}, request {exc.request_id})"
        ) from None


if __name__ == "__main__":
    main()
