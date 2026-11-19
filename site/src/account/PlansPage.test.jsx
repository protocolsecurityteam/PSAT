import { describe, it, expect, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";

import PlansPage, { formatPrice } from "./PlansPage.jsx";
import { PLAN_ART } from "./PlanArt.jsx";
import { setFetchHandler } from "../test/fetchMock.js";

// Deliberately not the real copy, so the page is shown to render whatever the API sends.
const PLANS = [
  {
    id: "free", name: "Pug", description: "Pug tier.", price_cents: 0, currency: "USD", interval: "month",
    features: ["Feature A"], coming_soon: false,
  },
  {
    id: "pro", name: "Bloodhound", description: "Bloodhound tier.", price_cents: 10000, currency: "USD", interval: "month",
    features: ["Everything in Pug", "Feature B"], coming_soon: true,
  },
];
const USER = { id: "u1", email: "alice@example.com", display_name: "Alice", avatar_url: null, is_admin: false };

function json(body, status) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function signedInAs(plan) {
  setFetchHandler("/api/me", () => ({ ...USER, plan }));
}

function signedOut() {
  setFetchHandler("/api/me", () => json({ detail: "Sign in required" }, 401));
}

function card(name) {
  return screen.getByRole("heading", { name }).closest("section");
}

describe("PlansPage", () => {
  it("formats prices from cents", () => {
    expect(formatPrice(PLANS[0])).toBe("$0");
    expect(formatPrice(PLANS[1])).toBe("$100 / month");
    expect(formatPrice({ price_cents: 1999, currency: "USD", interval: "month" })).toBe("$19.99 / month");
  });

  it("shows the catalogue and a sign-in prompt to a signed-out visitor", async () => {
    signedOut();
    setFetchHandler("/api/plans", () => PLANS);
    const onAuth = vi.fn();
    window.addEventListener("psat:auth-required", onAuth);
    render(<PlansPage />);
    expect(await screen.findByRole("heading", { name: "Pug" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1, name: "My plan" })).toBeInTheDocument();
    expect(within(card("Pug")).getByText("$0")).toBeInTheDocument();
    expect(within(card("Bloodhound")).getByText("$100 / month")).toBeInTheDocument();
    expect(within(card("Bloodhound")).getByText("Feature B")).toBeInTheDocument();
    expect(await screen.findByText(/Sign in to see which plan/)).toBeInTheDocument();
    expect(screen.queryByText("Current plan")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(onAuth).toHaveBeenCalled();
    window.removeEventListener("psat:auth-required", onAuth);
  });

  it("marks Free as current for a free user and Pro as not purchasable", async () => {
    signedInAs("free");
    setFetchHandler("/api/plans", () => PLANS);
    render(<PlansPage />);
    expect(await within(await screen.findByRole("region", { name: "Pug" })).findByText("Current plan")).toBeInTheDocument();
    expect(within(card("Bloodhound")).queryByText("Current plan")).toBeNull();
    const comingSoon = within(card("Bloodhound")).getByRole("button", { name: "Coming soon" });
    expect(comingSoon).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Sign in" })).toBeNull();
    expect(screen.getAllByText("Current plan")).toHaveLength(1);
  });

  it("marks Pro as current for a pro user", async () => {
    signedInAs("pro");
    setFetchHandler("/api/plans", () => PLANS);
    render(<PlansPage />);
    expect(await within(await screen.findByRole("region", { name: "Bloodhound" })).findByText("Current plan")).toBeInTheDocument();
    expect(within(card("Pug")).queryByText("Current plan")).toBeNull();
    expect(screen.queryByRole("button", { name: "Coming soon" })).toBeNull();
  });

  it("shows each plan's dog as accessible pixel art", async () => {
    signedInAs("free");
    setFetchHandler("/api/plans", () => PLANS);
    render(<PlansPage />);
    const pug = within(await screen.findByRole("region", { name: "Pug" })).getByRole("img", { name: "Pixel art of a pug" });
    const hound = within(card("Bloodhound")).getByRole("img", { name: "Pixel art of a bloodhound" });
    for (const svg of [pug, hound]) {
      expect(svg.tagName.toLowerCase()).toBe("svg");
      expect(svg.getAttribute("shape-rendering")).toBe("crispEdges");
      expect(svg.querySelector("title")).not.toBeNull();
      expect(svg.querySelectorAll("rect").length).toBeGreaterThan(20);
      expect(svg.querySelector("image")).toBeNull();
    }
    expect(screen.getAllByRole("img")).toHaveLength(2);
  });

  it("draws each dog on a full 24×24 grid using only its own palette", () => {
    for (const art of Object.values(PLAN_ART)) {
      expect(art.rows).toHaveLength(24);
      for (const row of art.rows) {
        expect(row).toHaveLength(24);
        for (const key of row) if (key !== ".") expect(art.palette).toHaveProperty(key);
      }
    }
  });

  it("shows a loading state until the catalogue arrives", async () => {
    signedInAs("free");
    setFetchHandler("/api/plans", () => new Promise(() => {}));
    render(<PlansPage />);
    expect(screen.getByText("Loading…")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Pug" })).toBeNull();
  });

  it("shows an error when the catalogue can't be read", async () => {
    signedInAs("free");
    setFetchHandler("/api/plans", () => json({ detail: "boom" }, 500));
    render(<PlansPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't load plans");
    expect(screen.queryByText("Loading…")).toBeNull();
  });
});
