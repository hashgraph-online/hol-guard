import { expect, test } from "./fixtures";
import { queue, searchQueue } from "./inbox-helpers";

// Read-only checks of browser approval cards built by the real daemon. The seed
// stores Playwright calls the way a hook does; the daemon derives each card
// when the queue is read, so nothing here is a mocked API response. The calls
// are filed as Codex, the app the inbox seed already queues for, so the Home
// apps list keeps its seeded states.

const SEARCH = "browser-e2e";

type BrowserSeed = { workspace: string; requests: Record<"navigate" | "upload", string>; pendingCount: number };

test("the queue shows each seeded browser call", async ({ page, state }) => {
  const seed = state.seeded["browser"] as unknown as BrowserSeed;
  await page.goto("/inbox");
  await searchQueue(page, SEARCH);
  await expect(queue(page).getByRole("option")).toHaveCount(seed.pendingCount);
});

test("a navigation card names the site the agent opens", async ({ page }) => {
  await page.goto("/inbox");
  await searchQueue(page, SEARCH);
  await queue(page).getByRole("option").filter({ hasNotText: /upload/i }).first().click();
  await expect(page.getByText("Codex wants to open shop.example.test")).toBeVisible();
  await expect(page.getByText(/Always allow/).first()).toBeVisible();
});

test("an upload card lists each file and flags the key file", async ({ page }) => {
  await page.goto("/inbox");
  await searchQueue(page, SEARCH);
  await queue(page).getByRole("option").filter({ hasText: /upload/i }).first().click();
  await expect(page.getByText("q3-summary.pdf", { exact: true })).toBeVisible();
  await expect(page.getByText("id_ed25519", { exact: true })).toBeVisible();
  await expect(page.getByText("Looks like a key or sign-in file", { exact: true })).toBeVisible();
});
