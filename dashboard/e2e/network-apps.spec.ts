import { expect, test } from "@playwright/test";
import { freeStateSnapshot } from "./fixture-states";
import { openNetwork } from "./network-enrollment-fixtures";
import { PROTECTION_CHECK_IDS } from "../src/protection-health";

test("local hook checks stay separate from cloud access", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  const { calls, openTab } = await openNetwork(page);
  const checks = PROTECTION_CHECK_IDS.map(check_id => ({ check_id, status: "pass", reason_code: check_id + "_verified" }));
  await page.route("**/v1/runtime**", route => route.fulfill({ json: {
    ...freeStateSnapshot,
    managed_installs: ["muse", "grok", " Muse ", "bad/path"].map(harness => ({ harness, active: true, workspace: "private-path" })),
    protection_health: { schema_version: "guard.protection-health.v1", checks, apps: [{ harness: "muse", checks }] },
  } }));
  await page.reload();
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Local app checks" });
  const rows = panel.getByRole("listitem");
  await expect(rows).toHaveCount(2);
  await expect(rows.filter({ hasText: "Muse Code" })).toContainText("Protected");
  await expect(rows.filter({ hasText: "Grok CLI" })).toContainText("Check setup");
  await expect(panel).not.toContainText("private-path");
  await expect(panel).toContainText("Grok Bot");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
  await panel.getByRole("button", { name: "Check Grok CLI setup" }).click();
  await expect(page.getByRole("tab", { name: "Settings", selected: true })).toBeVisible();
  await expect(page).toHaveURL(/\/apps\/grok\?tab=settings/);
  expect(calls).toEqual([]);
});
