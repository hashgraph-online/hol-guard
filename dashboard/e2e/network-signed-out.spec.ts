import { expect, test } from "@playwright/test";

import { settingsFixture } from "./network-settings-fixture";

const DAEMON = "guardDaemon=http://127.0.0.1:4781";

test("a signed-out window offers Reconnect, then Clusters loads without a reload", async ({ page }) => {
  await settingsFixture(page, true);
  let signedOut = true;
  await page.route("**/v1/**", (route) => (signedOut
    ? route.fulfill({ status: 401, json: { error: "unauthorized" } })
    : route.fallback()));

  await page.route("**/v1/initialize", (route) => (signedOut
    ? route.fallback()
    : route.fulfill({ json: { dashboard_session_token: "test-session" } })));

  await page.goto(`/clusters?${DAEMON}`);
  await expect(page.getByRole("heading", { name: "This window needs a signed session" })).toBeVisible({ timeout: 25_000 });
  await expect(page.getByRole("heading", { level: 1, name: "Clusters" })).toBeVisible();
  await expect(page.getByText("Your Clusters appear here once this window is connected to Guard.")).toBeVisible();
  await expect(page.getByText(/Reload to retry/)).toHaveCount(0);
  const menuItem = page.locator('[data-navigation-item="clusters"]').first();
  await expect(menuItem).toBeVisible();
  await menuItem.click();
  await expect(page).toHaveURL(/\/clusters/);
  await expect(page.locator('[data-navigation-item="swarm"]')).toHaveCount(0);

  // Guard refuses a window that never had a session, so the card must say how to open a signed one.
  await page.getByRole("button", { name: "Reconnect" }).click();
  await expect(page.getByText(/run hol-guard dashboard in your own terminal/)).toBeVisible();

  signedOut = false;
  await page.getByRole("button", { name: "Reconnect" }).click();
  await expect(page.getByRole("heading", { name: "Put your AI apps in one conversation." })).toBeVisible({ timeout: 10_000 });
});

test("a failed settings read on a connected window can be retried", async ({ page }) => {
  await settingsFixture(page, true);
  let failing = true;
  await page.route("**/v1/settings", (route) => (failing
    ? route.fulfill({ status: 500, json: { error: "unavailable" } })
    : route.fallback()));

  await page.goto(`/clusters?${DAEMON}`);
  await expect(page.getByText("Guard couldn’t check whether Clusters is on.")).toBeVisible({ timeout: 25_000 });
  await expect(page.getByText(/once this window is connected/)).toHaveCount(0);

  failing = false;
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByRole("heading", { name: "Put your AI apps in one conversation." })).toBeVisible();
});
