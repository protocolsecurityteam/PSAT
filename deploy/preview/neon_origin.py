"""Add or remove only the exact preview origin on the configured staging Auth branch."""

from __future__ import annotations

import argparse
import os
from urllib.parse import quote

import requests

from deploy.preview.control import build_plan


def configure(session: requests.Session, branch: str, auth_url: str, origin: str, *, remove: bool) -> None:
    auth = session.get(branch + "/auth", timeout=15)
    auth.raise_for_status()
    if auth.json()["base_url"].rstrip("/") != auth_url.rstrip("/"):
        raise ValueError("Neon branch does not match STAGING_NEON_AUTH_BASE_URL")

    url = branch + "/auth/domains"
    domains = session.get(url, timeout=15)
    domains.raise_for_status()
    entry = {"domain": origin, "auth_provider": "better_auth"}
    exists = entry in domains.json()["domains"]
    if remove and exists:
        session.delete(
            url, json={"domains": [{"domain": origin}], "auth_provider": "better_auth"}, timeout=15
        ).raise_for_status()
    elif not remove and not exists:
        session.post(url, json=entry, timeout=15).raise_for_status()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["ensure", "remove"])
    args = parser.parse_args()
    plan = build_plan(
        os.environ["PR_NUMBER"], os.environ["PSAT_STAGING_FLY_ORG"], os.environ["PSAT_PREVIEW_APP_PREFIX"]
    )
    origin = f"https://{plan.app}.fly.dev"
    auth_url = os.environ["STAGING_NEON_AUTH_BASE_URL"].rstrip("/")
    key = os.getenv("NEON_STAGING_AUTH_API_KEY")
    if not key:
        # An operator can pre-register this exact origin. Confirm Neon accepts the same
        # callback the site uses before offering Checkout on such a preview.
        if args.action == "ensure":
            check = requests.post(
                auth_url + "/sign-in/social",
                headers={"Origin": origin},
                json={"provider": "google", "callbackURL": origin + "/account/plan", "disableRedirect": True},
                allow_redirects=False,
                timeout=15,
            )
            if check.status_code == 200 and check.json().get("url"):
                return
        raise SystemExit("Configure the staging project key NEON_STAGING_AUTH_API_KEY to manage this preview origin")
    project = quote(os.environ["NEON_STAGING_AUTH_PROJECT_ID"], safe="")
    branch = quote(os.environ["NEON_STAGING_AUTH_BRANCH_ID"], safe="")
    with requests.Session() as session:
        session.headers["Authorization"] = "Bearer " + key
        configure(
            session,
            f"https://console.neon.tech/api/v2/projects/{project}/branches/{branch}",
            auth_url,
            origin,
            remove=args.action == "remove",
        )


if __name__ == "__main__":
    main()
