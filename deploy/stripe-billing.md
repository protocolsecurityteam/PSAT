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

Same-repository PRs into `main`, `staging`, or `feat/pug-bloodhound-plans` get a public HTTPS preview and their own sandbox billing destination. Open **My plan** from the deployment comment, sign in, and use a Stripe test card. Checkout and the customer portal return to the originating PR. Each preview reconciles subscriptions only for customers present in its database.

Configure the GitHub **staging** environment once:

| Setting | Value |
| --- | --- |
| Secret `STRIPE_SECRET_KEY` | Sandbox secret key with Checkout and portal access and permission to manage webhook endpoints |
| Secret `STRIPE_BLOODHOUND_PRICE_ID` | Sandbox Bloodhound monthly price |
| Secret `NEON_STAGING_AUTH_API_KEY` | Neon organization API key scoped to the staging project |
| Variables `NEON_STAGING_AUTH_PROJECT_ID`, `NEON_STAGING_AUTH_BRANCH_ID`, `STAGING_NEON_AUTH_BASE_URL` | Staging project ID, Auth branch ID and that branch’s Auth base URL |

GitHub registers the exact preview origin with Neon Auth. It creates a Stripe webhook for the preview, stages its signing secret directly on the Fly app, and reuses it on subsequent deployments. Closing a PR removes its managed Stripe endpoint and Neon origin before releasing the Fly hostname. A pre-registered Neon origin can also deploy while the project key is being configured. Cleanup requires the staging project key. Stripe limits event destinations per sandbox, so close unused previews if the account reaches its limit.

## Local testing and production

For local testing, point the origin at the local frontend and forward the events to the API:

```sh
stripe listen --events customer.subscription.created,customer.subscription.updated,customer.subscription.deleted \
  --forward-to localhost:8000/api/billing/webhook
```

Use the signing secret printed by that listener for the local server. Sign in as a Pug user, open `/account/plan`, click **Buy**, and complete Checkout with a Stripe test card. Verify Bloodhound becomes current and **Manage billing** opens the customer portal. End the subscription and verify the account returns to Pug once Stripe reports the subscription has ended.

For launch, repeat setup in live mode with the live price ID, live API key, live portal, and live endpoint signing secret. Keep sandbox and production customer records in their respective databases. A scheduled cancellation keeps Bloodhound active until the paid period ends. The server reconciles the current subscription for the configured price on return and on signed events, so a replayed or late event picks up the current Stripe status.
