import { expect, test } from "@playwright/test";
import { openNetwork } from "./network-enrollment-fixtures";

test("external keys need a full independent match to pair or resume", async ({ page }) => {
  const { openTab } = await openNetwork(page);
  let state = "pending_pairing";
  const approvals: unknown[] = [];
  const key = "ab".repeat(32);
  await page.route("**/v1/agent-network/agents", route => route.fulfill({ json: { items: [{
    agent_id: "external", network_id: "alpha", display_name: "River", provider: "api",
    fingerprint_prefix: key.slice(0, 12), capability_state: "pending", state, last_seen_at: "2026-01-01T00:00:00Z",
  }] } }));
  await page.route("**/v1/agent-network/agents/external/approve", route => {
    const body = route.request().postDataJSON();
    approvals.push(body);
    if (body.fingerprint_sha256 !== key) return route.fulfill({ status: 409, json: { error: "fingerprint_mismatch" } });
    state = "paired";
    return route.fulfill({ json: { agent_id: "external", state } });
  });
  await page.route("**/v1/agent-network/agents/external/pause", route => {
    state = "paused";
    return route.fulfill({ json: { agent_id: "external", state } });
  });
  await openTab("Agents");
  const field = page.getByLabel("Full fingerprint from the agent");
  const pair = page.getByRole("button", { name: "Pair key" });
  await field.fill(key.slice(0, 12));
  await expect(pair).toBeDisabled();
  expect(approvals).toEqual([]);
  await field.fill(key.slice(0, 62) + "cd");
  await pair.click();
  await expect(page.getByText(/The fingerprint doesn’t match/)).toBeVisible();
  await expect(field).toBeEmpty();
  await field.fill(key.toUpperCase());
  await pair.click();
  await expect(page.getByText("Key paired", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Pause", exact: true }).click();
  await expect(field).toBeEmpty();
  await field.fill(key);
  await page.getByRole("button", { name: "Resume pairing" }).click();
  await expect(page.getByText("Key paired", { exact: true })).toBeVisible();
  expect(approvals.slice(1)).toEqual(["pending_pairing", "paused"].map(expected_state => ({
    network_id: "alpha", expected_state, expected_last_seen_at: "2026-01-01T00:00:00Z", fingerprint_sha256: key,
  })));
});
