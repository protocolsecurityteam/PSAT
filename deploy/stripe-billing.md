# Bloodhound billing

Bloodhound is a $100 USD monthly support subscription. Pug includes the current features. Checkout and billing management use Stripe-hosted pages.

1. In Stripe's sandbox, create the **Bloodhound** product with a flat recurring price of **$100.00 USD every month**, quantity one. Copy its `price_…` ID. Enable card payments for Checkout.
2. In the customer portal settings, activate the portal and enable payment-method updates and subscription cancellation. Choose when Stripe should end the subscription on cancellation.
3. Create a webhook event destination for the account with **snapshot** payloads. Select `customer.subscription.created`, `customer.subscription.updated`, and `customer.subscription.deleted`. Use the public HTTPS site URL followed by `/api/billing/webhook`. In production this is `https://snif.sh/api/billing/webhook`. Stripe must be able to POST through the public edge with its original request body and `Stripe-Signature` header. Copy the endpoint's signing secret.
4. Configure the following values on the PSAT **API server** and apply the Alembic migrations with the deployment. The frontend uses the session URL returned by the server.

| API setting | Value |
| --- | --- |
| `STRIPE_SECRET_KEY` | Secret API key from the same Stripe account and mode as the price |
| `STRIPE_BLOODHOUND_PRICE_ID` | Recurring `price_…` ID from step 1 |
| `STRIPE_WEBHOOK_SECRET` | This event destination's `whsec_…` signing secret |
| `PSAT_PUBLIC_BASE_URL` | Browser-facing origin, e.g. `https://snif.sh`. The first configured `PSAT_SITE_ORIGIN` also works. |

## Staging on GitHub

In GitHub **Settings → Environments → staging**, set the environment variable `PSAT_PUBLIC_PREVIEW_PR` to the number of the PR you want to publish. The workflow accepts same-repository PRs targeting `staging` or the stacked `feat/pug-bloodhound-plans` branch. It publishes the selected website over HTTPS and posts its links on the PR. Checkout, the customer portal, and sign-in use the same Fly origin.

For PR #271:

1. In Stripe’s sandbox, open **Workbench → Webhooks → Add destination**. Choose the three subscription events listed above, select **Webhook endpoint**, and enter `https://psat-staging-pr-271.fly.dev/api/billing/webhook`.
2. Open that destination and reveal its signing secret. In the GitHub **staging** environment, save it as `STRIPE_WEBHOOK_SECRET`. Also set the sandbox `STRIPE_SECRET_KEY` and `STRIPE_BLOODHOUND_PRICE_ID`.
3. Add `https://psat-staging-pr-271.fly.dev` to the staging Neon Auth trusted domains and configure the GitHub Actions variable `STAGING_NEON_AUTH_BASE_URL` with the staging branch's Auth URL.
4. Run the PR deployment after changing the settings. Open `https://psat-staging-pr-271.fly.dev/account/plan`, sign in and test the purchase. In Stripe, check that the subscription event delivery returned HTTP 200.

The website can deploy before you finish setting up Stripe. Billing activates when all three values are configured. The selected PR owns the staging billing destination. When switching to another PR, close the previous preview, disable its destination in Stripe, and use the new preview’s own URL and signing secret. The normal cleanup workflow removes the Fly app when its PR closes.

## Local testing and production

For local testing, point the origin at the local frontend and forward the events to the API:

```sh
stripe listen --events customer.subscription.created,customer.subscription.updated,customer.subscription.deleted \
  --forward-to localhost:8000/api/billing/webhook
```

Use the signing secret printed by that listener for the local server. Sign in as a Pug user, open `/account/plan`, click **Buy**, and complete Checkout with a Stripe test card. Verify Bloodhound becomes current and **Manage billing** opens the customer portal. End the subscription and verify the account returns to Pug once Stripe reports the subscription has ended.

For launch, repeat setup in live mode with the live price ID, live API key, live portal, and live endpoint signing secret. Keep sandbox and production customer records in their respective databases. A scheduled cancellation keeps Bloodhound active until the paid period ends. The server reconciles the current subscription for the configured price on return and on signed events, so a replayed or late event picks up the current Stripe status.
