import { expect, test } from "@playwright/test";
import { openSection } from "./network-enrollment-fixtures";
import { openEnabledNetworks } from "./network-settings-fixture";

test("diagnostics copy only previewed categories and discard stale status on failure", async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: async (value: string) => { document.body.dataset.copiedReport = value; } },
    });
  });
  await openEnabledNetworks(page);
  let unavailable = false;
  await page.route("**/v1/agent-network/status", route => unavailable ? route.abort() : route.fulfill({ json: {
    enabled: true, networks: 1, device_key_id: "private-device", capability: "private-capability",
    broker: "private-url", enrollment_auth: "cloud_dpop_v1", secure_storage: "private-path",
    local_networks: [{ network_id: "private-id", display_name: "Team", mls_epoch: 1234,
      context_recipients: [{ key_id: "private-key", uaid: "private-account" }],
      details: { invite: "private-invite", text: "private-note", fingerprint: "private-fingerprint",
        history: "private-history", headers: "private-header" } }],
  } }));
  await page.getByText("Browse Clusters", { exact: true }).click();
  await page.getByRole("button", { name: "Team", exact: true }).click();
  await openSection(page, "Access");
  await page.getByText("Technical details", { exact: true }).click();
  const preview = page.locator("pre").filter({ hasText: "guard.network.diagnostics.v1" });
  const text = await preview.innerText();
  expect(JSON.parse(text)).toEqual({
    schema: "guard.network.diagnostics.v1", local: "available", scope: "network",
    keys: "epoch_present", enrollment: "cloud_dpop_v1",
  });
  const copy = page.getByRole("button", { name: "Copy diagnostics" });
  await expect(page.locator("body")).not.toHaveAttribute("data-copied-report");
  await copy.click();
  await expect(page.locator("body")).toHaveAttribute("data-copied-report", text);
  unavailable = true;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(preview).toContainText("status_unavailable");
  await expect(preview).not.toContainText(/private-|cloud_dpop_v1|epoch_present/);
  await expect(page.getByText("Diagnostics copied.")).toHaveCount(0);
});
