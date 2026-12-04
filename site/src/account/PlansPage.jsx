import { useEffect, useState } from "react";

import { api } from "../api/client.js";
import { refreshSession, requestSignIn, useSession } from "../api/session.js";
import PlanArt from "./PlanArt.jsx";

export function formatPrice(plan) {
  const cents = plan.price_cents;
  const amount = new Intl.NumberFormat("en-US", {
    style: "currency",
    currency: plan.currency || "USD",
    minimumFractionDigits: cents % 100 === 0 ? 0 : 2,
  }).format(cents / 100);
  return cents > 0 && plan.interval ? `${amount} / ${plan.interval}` : amount;
}

function PlanCard({ plan, current, busy, onBuy }) {
  const headingId = `plan-${plan.id}-name`;
  const noteId = `plan-${plan.id}-buy-note`;
  return (
    <section className={`panel plan-card${current ? " plan-card-current" : ""}`} aria-labelledby={headingId}>
      <header className="plan-card-header">
        <PlanArt planId={plan.id} />
        <h2 id={headingId}>{plan.name}</h2>
        {current && <span className="plan-badge">Current plan</span>}
      </header>
      <p className="plan-price">{formatPrice(plan)}</p>
      <p className="muted plan-description">{plan.description}</p>
      <ul className="plan-features">
        {plan.features.map((feature) => <li key={feature}>{feature}</li>)}
      </ul>
      {plan.price_cents > 0 && !current && (
        <div className="plan-action">
          <button type="button" className="btn" disabled={busy || plan.coming_soon}
            aria-describedby={plan.coming_soon ? noteId : undefined} onClick={onBuy}>
            {busy ? "Please wait…" : "Buy"}
          </button>
          {plan.coming_soon && <span id={noteId} className="muted plan-action-note">Checkout unavailable</span>}
        </div>
      )}
    </section>
  );
}

export default function PlansPage() {
  const { status, user } = useSession();
  const [plans, setPlans] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    let cancelled = false;
    api("/api/plans", { silent: true })
      .then((rows) => { if (!cancelled) setPlans(Array.isArray(rows) ? rows : []); })
      .catch((err) => { if (!cancelled) setError(err.message || "Request failed"); });
    return () => { cancelled = true; };
  }, []);

  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [billingError, setBillingError] = useState("");
  const returned = new URLSearchParams(window.location.search).get("billing");
  const accountId = user?.id;

  useEffect(() => {
    if (!accountId || !["success", "portal"].includes(returned)) return;
    let cancelled = false;
    setBusy(true);
    api("/api/me/billing/sync", { method: "POST" })
      .then(async ({ plan }) => {
        if (cancelled) return;
        await refreshSession();
        if (!cancelled && returned === "success") {
          setNotice(plan === "pro" ? "Your Bloodhound subscription is active." : "Payment is processing. Refresh to check your plan.");
        }
      })
      .catch((err) => { if (!cancelled) setBillingError(err.message); })
      .finally(() => { if (!cancelled) setBusy(false); });
    return () => { cancelled = true; };
  }, [accountId, returned]);

  async function openBilling(action) {
    if (status !== "signed_in") {
      requestSignIn();
      return;
    }
    setBusy(true);
    setBillingError("");
    try {
      const { url } = await api(`/api/me/billing/${action}`, { method: "POST" });
      window.location.assign(url);
    } catch (err) {
      setBillingError(err.message);
      setBusy(false);
    }
  }

  const currentPlan = status === "signed_in" ? user?.plan : null;

  return (
    <main className="page account-page plans-page">
      <div>
        <p className="eyebrow">Account</p>
        <h1>My plan</h1>
      </div>
      {status === "signed_out" && (
        <div className="plans-signin">
          <p className="lede">Sign in to see which plan your account is on.</p>
          <button type="button" className="btn" onClick={requestSignIn}>Sign in</button>
        </div>
      )}
      {notice && <p role="status">{notice}</p>}
      {billingError && <p className="account-error" role="alert">{billingError}</p>}
      {returned === "cancelled" && <p role="status">Checkout cancelled.</p>}
      {error ? (
        <p className="account-error" role="alert">Couldn&apos;t load plans: {error}</p>
      ) : plans === null ? (
        <p className="muted">Loading…</p>
      ) : (
        <div className="plans-grid">
          {plans.map((plan) => <PlanCard key={plan.id} plan={plan} current={plan.id === currentPlan} busy={busy || status === "unknown"} onBuy={() => openBilling("checkout")} />)}
        </div>
      )}
      {user?.has_billing_account && (
        <div><button type="button" className="btn" disabled={busy} onClick={() => openBilling("portal")}>Manage billing</button></div>
      )}
    </main>
  );
}
