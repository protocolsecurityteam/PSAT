import { test, expect } from "@playwright/test";

const SCORES = ["lido", "aave", "uniswap", "rocketpool", "compound", "curve", "makerdao", "balancer"].map((company, i) => ({
  company,
  model_version: "1.4.1-provisional",
  computed_at: null,
  grade_lambda: 92 - i * 8,
  confidence_pct: 70,
}));

test.describe("score carousel drag", () => {
  test.beforeEach(async ({ page }) => {
    await page.route((u) => u.pathname.startsWith("/api/"), (r) =>
      r.fulfill({ contentType: "application/json", body: "{}" }),
    );
    await page.route((u) => u.pathname === "/api/scores", (r) =>
      r.fulfill({ contentType: "application/json", body: JSON.stringify(SCORES) }),
    );
    await page.route(/\/logos\/.+\.svg$/, (r) => r.fulfill({ status: 404, body: "" }));
    await page.route(/api\.coingecko\.com\/.+/, (r) => r.fulfill({ contentType: "application/json", body: "{}" }));
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/");
    await page.locator(".home-scores").scrollIntoViewIfNeeded();
  });

  async function dragTrack(page, dx) {
    // The strip's visible middle; a given card may have scrolled off-screen.
    const box = await page.locator(".home-score-track").boundingBox();
    const y = box.y + box.height / 2;
    const x = box.x + box.width / 2;
    await page.mouse.move(x, y);
    await page.mouse.down();
    await page.mouse.move(x + dx / 2, y, { steps: 5 });
    await page.mouse.move(x + dx, y, { steps: 5 });
    await page.mouse.up();
  }

  async function settledScroll(page) {
    const track = page.locator(".home-score-track");
    await expect(track).not.toHaveClass(/is-dragging/);
    return track.evaluate((el) => el.scrollLeft);
  }

  test("dragging left scrolls forward and settles on a card edge without opening a card", async ({ page }) => {
    await dragTrack(page, -420);
    const scrollLeft = await settledScroll(page);
    expect(scrollLeft).toBeGreaterThan(0);

    const snapped = await page.locator(".home-score-track").evaluate((el) => {
      const origin = el.getBoundingClientRect().left;
      return [...el.children].some((c) => Math.abs(c.getBoundingClientRect().left - origin) < 2);
    });
    expect(snapped).toBe(true);
    await expect(page).toHaveURL(/\/$/);
    await expect(page.getByRole("button", { name: "Previous protocols" })).toBeEnabled();
  });

  test("dragging back right returns toward the start", async ({ page }) => {
    await dragTrack(page, -700);
    const forward = await settledScroll(page);
    await dragTrack(page, 700);
    const back = await settledScroll(page);
    expect(back).toBeLessThan(forward);
  });

  test("a plain click still opens the protocol", async ({ page }) => {
    await page.locator(".home-score-card", { hasText: "aave" }).click();
    await expect(page).toHaveURL(/\/company\/aave/);
  });
});
