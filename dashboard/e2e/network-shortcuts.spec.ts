import { expect, test, type Page } from "@playwright/test";
import { openNetwork } from "./network-enrollment-fixtures";

const device = "device:" + "a".repeat(64);

async function openPicker(page: Page) {
  await openNetwork(page);
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, enrollment_auth: "cloud_dpop_v1", enrollment_provisioned: false, networks: 1,
    local_networks: [{ network_id: "alpha", display_name: "Labs", mls_epoch: 1, device_enrollment_ref: device }],
  } }));
  let release!: () => void;
  const delayed = new Promise<void>(resolve => { release = resolve; });
  await page.route("**/v1/swarm", async route => {
    await delayed;
    await route.fulfill({ json: {
      schema: "guard-swarm-snapshot.v1", epoch: "one", observed_at_ms: 1, agents: [],
      adapters: ["codex", "cursor"].map(id => ({ id, label: id, installed: true, launch_supported: true, detail: "" })),
      discovery: { state: "ready", limited: false, detail: "" },
    } });
  });
  const pending = page.waitForRequest("**/v1/swarm");
  await page.goto("/clusters/alpha?guardDaemon=http://127.0.0.1:4175");
  await page.getByRole("button", { name: "Add an agent" }).click();
  await pending;
  const add = page.getByRole("button", { name: "Add Codex", exact: true });
  await expect(add).toBeEnabled();
  await expect(page.getByText(/Cloud registration isn’t active/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Add Cursor", exact: true })).toHaveCount(0);
  return { add, release };
}

test("save an app while discovery is pending", async ({ page }) => {
  const { add, release } = await openPicker(page);
  const item = { network_id: "alpha", agent_id: "local-test", state: "local", provider: "codex",
    display_name: "This device", fingerprint_prefix: "" };
  const saves: unknown[] = [];
  await page.route("**/v1/agent-network/agents", route => {
    if (route.request().method() === "POST") {
      saves.push(route.request().postDataJSON());
      return route.fulfill({ status: 201, json: item });
    }
    return route.fulfill({ json: { items: saves.length ? [item] : [], recovery_required: false } });
  });
  const heading = page.getByRole("heading", { name: "Codex", exact: true });
  try {
    await add.press("Enter");
    await expect(heading).toBeFocused();
    await expect(page.getByText("Added here", { exact: true })).toBeVisible();
    expect(saves).toEqual([{ network_id: "alpha", device_ref: device, local_app: "codex" }]);
  } finally {
    release();
  }
  await expect(page.getByRole("button", { name: "Add Cursor", exact: true })).toBeVisible();
  await expect(heading).toBeFocused();
});

test("shortcuts keep keyboard focus when discovery completes", async ({ page }) => {
  const { add, release } = await openPicker(page);
  await add.focus();
  release();
  await expect(page.getByRole("button", { name: "Add Cursor", exact: true })).toBeVisible();
  await expect(add).toBeFocused();
  const more = page.getByRole("button", { name: "Show all apps" });
  await more.press("Enter");
  await expect(page.getByRole("button", { name: "Add Grok CLI" })).toBeEnabled();
  await expect(page.getByRole("button", { name: "Add Muse Code" })).toBeEnabled();
  await expect(add).toHaveCount(1);
});
