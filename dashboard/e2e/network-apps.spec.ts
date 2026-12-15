import { expect, test } from "@playwright/test";
import { freeStateSnapshot } from "./fixture-states";
import { openNetwork } from "./network-enrollment-fixtures";
import { PROTECTION_CHECK_IDS } from "../src/protection-health";

test("a device can be set up before starting an app", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  const { calls, openTab } = await openNetwork(page);
  const empty = (route: import("@playwright/test").Route) => route.fulfill({ json: {
    schema: "guard-swarm-snapshot.v1", epoch: "one", observed_at_ms: 1, adapters: [], agents: [],
    discovery: { state: "ready", limited: false, detail: "" },
  } });
  await page.route("**/v1/swarm", empty);
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Register an agent with Broker" });
  await expect(panel.getByRole("button", { name: "Open Swarm" })).toBeVisible();
  await expect(panel.getByLabel("Managed agent")).toHaveCount(0);
  await expect(panel.getByText(/set up this device now/i)).toBeVisible();
  await expect(page.getByRole("button", { name: "Set up or manage profiles" })).toBeVisible();
  await page.getByRole("button", { name: "Labs", exact: true }).click();
  await openTab("Agents");
  await expect(panel.getByText(/All Networks.*This device/)).toBeVisible();
  await page.getByRole("button", { name: "All Networks", exact: true }).press("Enter");
  await expect(page.getByRole("heading", { name: "This device" })).toBeVisible();
  await openTab("Agents");
  await page.unroute("**/v1/swarm", empty);
  await panel.getByRole("button", { name: "Refresh agents" }).press("Enter");
  await expect(panel.getByLabel("Managed agent")).toBeVisible();
  expect(calls).toEqual([]);
});

test("same-name sessions show the selected local tool before any purchase", async ({ page }) => {
  const { calls, openTab } = await openNetwork(page, "manual", "claude-code");
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Register an agent with Broker" });
  const picker = panel.getByLabel("Managed agent");
  await expect(picker.locator("option")).toHaveText(["Choose an agent", "Local · Codex", "Local · Claude Code"]);
  await expect(picker).toHaveValue("");
  await picker.selectOption({ label: "Local · Claude Code" });
  await panel.getByLabel("Network for registration").selectOption("alpha");
  await panel.getByLabel("Agent name", { exact: true }).fill("River");
  await panel.getByRole("button", { name: "Get registration quote" }).click();
  await expect(panel.getByText("Local session: Local · Claude Code", { exact: true })).toBeVisible();
  expect(calls).toEqual([{ action: "quote", body: { agent_ref: "sha256:" + "c".repeat(64), network_id: "alpha" } }]);
});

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
