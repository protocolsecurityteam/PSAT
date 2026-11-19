import { useEffect, useState } from "react";

import { api } from "../api/client.js";
import { requestSignIn, useSession } from "../api/session.js";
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

function PlanCard({ plan, current }) {
  const headingId = `plan-${plan.id}-name`;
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
      {plan.coming_soon && !current && (
        <button type="button" className="ghost plan-action" disabled>Coming soon</button>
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
      {error ? (
        <p className="account-error" role="alert">Couldn&apos;t load plans: {error}</p>
      ) : plans === null ? (
        <p className="muted">Loading…</p>
      ) : (
        <div className="plans-grid">
          {plans.map((plan) => <PlanCard key={plan.id} plan={plan} current={plan.id === currentPlan} />)}
        </div>
      )}
    </main>
  );
}
