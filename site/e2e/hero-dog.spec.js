import { test, expect } from "@playwright/test";

test.describe("hero dog petting", () => {
  test.beforeEach(async ({ page }) => {
    await page.route((u) => u.pathname.startsWith("/api/"), (r) =>
      r.fulfill({ contentType: "application/json", body: "{}" }),
    );
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/");
    await page.getByRole("button", { name: "Pet the dog" }).waitFor();
  });

  const hearts = (page) => page.locator(".ph-heart");

  // Hearts fade within 1.4s, so a slow gesture can't be judged by what's on screen; count every one spawned.
  async function countSpawned(page) {
    await page.evaluate(() => {
      window.__heartsSpawned = 0;
      const dog = document.querySelector(".ph-dog");
      new MutationObserver((records) => {
        for (const r of records) {
          for (const n of r.addedNodes) if (n.classList?.contains("ph-heart")) window.__heartsSpawned += 1;
        }
      }).observe(dog, { childList: true });
    });
    return () => page.evaluate(() => window.__heartsSpawned);
  }

  async function dogBox(page) {
    return page.getByRole("button", { name: "Pet the dog" }).boundingBox();
  }

  test("a press puts one heart under the pointer and excites the eyes", async ({ page }) => {
    const box = await dogBox(page);
    const x = box.x + box.width * 0.3;
    const y = box.y + box.height * 0.7;
    await page.mouse.move(x, y);
    await page.mouse.down();
    await expect(hearts(page)).toHaveCount(1);
    await expect(page.locator(".ph-eye-l")).toHaveText(">");

    const heart = await hearts(page).first().evaluate((el) => ({
      x: el.style.getPropertyValue("--heart-x"),
      y: el.style.getPropertyValue("--heart-y"),
    }));
    expect(parseFloat(heart.x)).toBeCloseTo(30, 0);
    expect(parseFloat(heart.y)).toBeCloseTo(70, 0);
    await page.mouse.up();
  });

  test("dragging while pressed leaves a trail of hearts that all fade away", async ({ page }) => {
    const spawned = await countSpawned(page);
    const box = await dogBox(page);
    const y = box.y + box.height / 2;
    await page.mouse.move(box.x + box.width * 0.1, y);
    await page.mouse.down();
    await page.mouse.move(box.x + box.width * 0.9, y, { steps: 20 });
    await page.mouse.up();

    // ~0.8 × width of travel at one heart per 35px, plus the press itself.
    const expected = Math.floor((box.width * 0.8) / 35) + 1;
    const count = await spawned();
    expect(count).toBeGreaterThanOrEqual(expected - 1);
    expect(count).toBeLessThanOrEqual(expected + 1);

    await expect(hearts(page)).toHaveCount(0, { timeout: 4000 });
  });

  test("hearts stop outside the dog, resume on re-entry, and stop after release", async ({ page }) => {
    const spawned = await countSpawned(page);
    const box = await dogBox(page);
    const y = box.y + box.height / 2;
    await page.mouse.move(box.x + box.width * 0.5, y);
    await page.mouse.down();
    await page.mouse.move(box.x - 300, y, { steps: 20 });
    // The press, plus at most the trail up to the dog's edge.
    const leftDog = await spawned();
    expect(leftDog).toBeGreaterThanOrEqual(1);
    expect(leftDog).toBeLessThanOrEqual(Math.floor((box.width * 0.5) / 35) + 1);
    await page.mouse.move(box.x - 600, y, { steps: 20 });
    expect(await spawned()).toBe(leftDog);

    // Still pressed: coming back in starts a new trail at once.
    await page.mouse.move(box.x + 5, y, { steps: 20 });
    const reentered = await spawned();
    expect(reentered).toBeGreaterThan(leftDog);

    await page.mouse.up();
    await page.mouse.move(box.x + box.width * 0.9, y, { steps: 20 });
    expect(await spawned()).toBe(reentered);
  });
});
