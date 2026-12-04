import { expect, test } from "@playwright/test";

test("a signed-in Pug subscriber can reach Stripe Checkout from My plan", async ({ page }) => {
  await page.route("**/api/analyses", route => route.fulfill({ json: [] }));
  await page.route("**/api/auth/config", route => route.fulfill({ json: { enabled: true } }));
  await page.route("**/api/me", route => route.fulfill({ json: { id: "buyer", email: "buyer@example.test", plan: "free" } }));
  await page.route("**/api/plans", route => route.fulfill({ json: [
    { id: "free", name: "Pug", price_cents: 0, currency: "USD", interval: "month", features: [], coming_soon: false },
    { id: "pro", name: "Bloodhound", price_cents: 10000, currency: "USD", interval: "month", features: [], coming_soon: false },
  ] }));
  const hosted = "https://checkout.stripe.com/c/pay/cs_test_browser_fixture";
  await page.route("**/api/me/billing/checkout", route => {
    expect(route.request().method()).toBe("POST");
    return route.fulfill({ json: { url: hosted } });
  });
  await page.route(hosted, route => route.fulfill({ contentType: "text/html", body: "<title>Checkout fixture</title>" }));
  await page.goto("/account/plan");
  await page.getByRole("button", { name: "Buy", exact: true }).click();
  await expect(page).toHaveURL(hosted);
});
