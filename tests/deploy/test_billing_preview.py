from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import stripe

from deploy.preview import neon_origin, stripe_webhook
from deploy.preview.control import build_plan


def test_two_preview_endpoints_retry_and_cleanup(monkeypatch):
    endpoints = Mock()
    records = []
    endpoints.list.return_value.auto_paging_iter.side_effect = lambda: iter(records)
    staged = {}

    def create(params):
        ep = stripe.WebhookEndpoint.construct_from(
            {"id": f"we_{len(records)}", "livemode": False, "status": "enabled", "secret": "whsec_fake", **params},
            "sk_test_fixture",
        )
        records.append(ep)
        return ep

    def update(endpoint_id, params):
        ep = next(ep for ep in records if ep.id == endpoint_id)
        for key, value in params["metadata"].items():
            ep.metadata[key] = value

    endpoints.create.side_effect = create
    endpoints.update.side_effect = update
    endpoints.delete.side_effect = lambda eid: records.remove(next(ep for ep in records if ep.id == eid))
    monkeypatch.setattr(stripe_webhook, "signing_secret_digest", staged.get)
    monkeypatch.setattr(stripe_webhook, "stage_secret", lambda app, value: staged.update({app: "digest-" + app}))
    a, b = [build_plan(n, "psat-staging", "psat-stage-pr") for n in (42, 43)]
    for plan in [a, a, b]:
        stripe_webhook.reconcile(endpoints, plan, "org/repo", remove=False)
    assert [ep.url for ep in records] == [f"https://{p.app}.fly.dev/api/billing/webhook" for p in (a, b)]
    assert endpoints.create.call_count == 2
    for _ in range(2):
        stripe_webhook.reconcile(endpoints, a, "org/repo", remove=True)
    assert [ep.metadata["psat_app"] for ep in records] == [b.app]
    assert endpoints.delete.call_count == 1


def test_incomplete_creation_is_repaired_and_unowned_endpoints_survive(monkeypatch):
    plan = build_plan(43, "psat-staging", "psat-stage-pr")
    endpoints = Mock()
    url = f"https://{plan.app}.fly.dev/api/billing/webhook"
    owner = {"psat_app": plan.app, "psat_repo": "org/repo"}
    owned = SimpleNamespace(id="orphan", livemode=False, url=url, metadata=owner)
    other = SimpleNamespace(id="other", livemode=False, url=url, metadata={})
    live = SimpleNamespace(id="live", livemode=True, url=url, metadata=owner)
    endpoints.list.return_value.auto_paging_iter.return_value = [owned, other, live]
    endpoints.create.return_value = SimpleNamespace(id="fresh", secret="whsec_fake")
    monkeypatch.setattr(stripe_webhook, "signing_secret_digest", Mock(side_effect=[None, "newdigest"]))
    stage = Mock()
    monkeypatch.setattr(stripe_webhook, "stage_secret", stage)
    stripe_webhook.reconcile(endpoints, plan, "org/repo", remove=False)
    endpoints.delete.assert_called_once_with("orphan")
    stage.assert_called_once_with(plan.app, "whsec_fake")
    endpoints.update.assert_called_once_with("fresh", {"metadata": {"fly_secret_digest": "newdigest"}})


def test_stage_secret_uses_stdin_only(monkeypatch):
    run = Mock()
    monkeypatch.setattr(stripe_webhook.subprocess, "run", run)
    stripe_webhook.stage_secret("psat-stage-pr-1", "whsec_example")
    assert "whsec_example" not in " ".join(run.call_args.args[0])
    assert run.call_args.kwargs["input"] == "STRIPE_WEBHOOK_SECRET=whsec_example\n"
    with pytest.raises(ValueError):
        stripe_webhook.stage_secret("psat-stage-pr-1", "whsec_broken\nOTHER=x")


@pytest.mark.parametrize(
    ("remove", "exists", "verb"),
    [(False, False, "post"), (True, True, "delete"), (False, True, None), (True, False, None)],
)
def test_neon_only_changes_this_exact_origin(remove, exists, verb):
    session = Mock()
    origin = "https://psat-stage-pr-1.fly.dev"
    auth = Mock()
    auth.json.return_value = {"base_url": "https://neon.example/auth"}
    domains = Mock()
    adjacent = {"domain": origin.replace("-1.", "-10."), "auth_provider": "better_auth"}
    entry = {"domain": origin, "auth_provider": "better_auth"}
    domains.json.return_value = {"domains": [adjacent, entry] if exists else [adjacent]}
    session.get.side_effect = [auth, domains]
    neon_origin.configure(session, "branch", auth.json()["base_url"], origin, remove=remove)
    if verb == "post":
        session.post.assert_called_once_with("branch/auth/domains", json=entry, timeout=15)
    elif verb == "delete":
        session.delete.assert_called_once_with(
            "branch/auth/domains", json={"domains": [{"domain": origin}], "auth_provider": "better_auth"}, timeout=15
        )
    else:
        session.post.assert_not_called()
        session.delete.assert_not_called()


def test_neon_refuses_wrong_auth_branch():
    session = Mock()
    session.get.return_value.json.return_value = {"base_url": "wrong"}
    with pytest.raises(ValueError, match="branch"):
        neon_origin.configure(session, "branch", "expected", "origin", remove=True)
    session.delete.assert_not_called()


def test_webhook_cli_rejects_live_keys_and_checks_sandbox_price(monkeypatch):
    import sys

    monkeypatch.setattr(sys, "argv", ["stripe_webhook", "ensure"])
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_live_example")
    with pytest.raises(SystemExit, match="sandbox"):
        stripe_webhook.main()
    for k, v in {
        "PR_NUMBER": "42",
        "PSAT_STAGING_FLY_ORG": "psat-staging",
        "PSAT_PREVIEW_APP_PREFIX": "psat-stage-pr",
        "GITHUB_REPOSITORY": "org/repo",
        "STRIPE_SECRET_KEY": "sk_test_example",
        "STRIPE_BLOODHOUND_PRICE_ID": "price_example",
    }.items():
        monkeypatch.setenv(k, v)
    api, price, reconcile = Mock(), Mock(), Mock()
    monkeypatch.setattr(stripe_webhook.stripe, "StripeClient", Mock(return_value=api))
    monkeypatch.setattr(stripe_webhook, "require_bloodhound_price", price)
    monkeypatch.setattr(stripe_webhook, "reconcile", reconcile)
    stripe_webhook.main()
    price.assert_called_once_with(api, "price_example")
    assert reconcile.call_args.kwargs == {"remove": False}
    monkeypatch.setattr(sys, "argv", ["stripe_webhook", "remove"])
    stripe_webhook.main()
    price.assert_called_once()
    assert reconcile.call_args.kwargs == {"remove": True}


def test_fly_reports_staged_signing_secret_without_exposing_value(monkeypatch):
    outputs = [b'[{"name":"* STRIPE_WEBHOOK_SECRET","digest":"fresh"}]', b"[]"]
    monkeypatch.setattr(stripe_webhook.subprocess, "check_output", Mock(side_effect=outputs))
    assert stripe_webhook.signing_secret_digest("preview") == "fresh"
    assert stripe_webhook.signing_secret_digest("preview") is None
