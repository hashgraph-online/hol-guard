import { expect, test, type Page } from "@playwright/test";
import { defaultSettingsPayload, emptyInventoryPayload, emptyPoliciesPayload, emptyReceiptsPayload, freeStateSnapshot } from "./fixture-states";

async function settingsFixture(page: Page, eligible: boolean, delayFirstSave = false) {
  const writes: boolean[] = [];
  let enabled = false;
  let released = false;
  let readsAfterRelease = 0;
  let releaseFirstSave!: () => void;
  const holdFirstSave = new Promise<void>((resolve) => { releaseFirstSave = resolve; });
  const snapshot = () => ({
    ...defaultSettingsPayload,
    settings: {
      ...defaultSettingsPayload.settings,
      ...(eligible ? { network_alpha_eligible: true, experimental_agent_networks_enabled: enabled } : {}),
    },
  });
  await page.route("**/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    let json: unknown = {};
    if (path.endsWith("/initialize")) json = { auth_token: "test-session" };
    else if (path === "/v1/runtime") json = freeStateSnapshot;
    else if (path === "/v1/requests") json = { items: [], next_cursor: null, total_pending_count: 0, total_count: 0 };
    else if (path === "/v1/receipts") json = emptyReceiptsPayload;
    else if (path === "/v1/policy") json = emptyPoliciesPayload;
    else if (path === "/v1/inventory") json = emptyInventoryPayload;
    else if (path === "/v1/agent-network/status") json = { enabled, networks: 0, local_networks: [] };
    else if (path === "/v1/settings") {
      if (request.method() === "POST") {
        const draft = request.postDataJSON().settings;
        expect(draft).not.toHaveProperty("network_alpha_eligible");
        expect(typeof draft.experimental_agent_networks_enabled).toBe("boolean");
        enabled = draft.experimental_agent_networks_enabled;
        writes.push(enabled);
        const response = snapshot();
        if (delayFirstSave && writes.length === 1) await holdFirstSave;
        return route.fulfill({ json: response });
      }
      if (released) readsAfterRelease += 1;
      json = snapshot();
    }
    await route.fulfill({ json });
  });
  await page.goto("/settings?section=experimental&guardDaemon=http://127.0.0.1:4175");
  return {
    toggle: page.getByRole("switch", { name: "Enable Agent Networks" }),
    save: page.getByRole("button", { name: "Save settings", exact: true }),
    networks: page.locator('[data-navigation-item="networks"]'),
    disableElsewhere: () => { enabled = false; },
    release: () => { released = true; releaseFirstSave(); },
    readsAfterRelease: () => readsAfterRelease,
    writes,
  };
}

test("alpha saves Network opt-in and updates the shell immediately", async ({ page }) => {
  const { toggle, save, networks, writes } = await settingsFixture(page, true);
  const swarm = page.locator('[data-navigation-item="swarm"]');
  await expect(swarm.first()).toBeAttached();
  await expect(toggle).not.toBeChecked();
  await expect(networks).toHaveCount(0);
  await toggle.click();
  await save.click();
  await expect(networks.first()).toBeAttached();
  await expect(swarm).toHaveCount(0);
  await toggle.click();
  await save.click();
  await expect(networks).toHaveCount(0);
  await expect(swarm.first()).toBeAttached();
  expect(writes).toEqual([true, false]);
});

for (const width of [375, 1280]) {
  test(`Networks opens local Swarm first and preserves history at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 820 });
    const remote: string[] = [];
    page.on("request", request => {
      if (request.url().includes("/v1/agent-network/")) remote.push(request.url());
    });
    const { toggle, save, networks, disableElsewhere } = await settingsFixture(page, true);
    await toggle.click();
    await save.click();
    await expect(networks.first()).toBeAttached();
    const mobile = width < 768;
    const menu = page.getByTestId("mobile-more-navigation");
    if (mobile) await menu.click();
    const entry = page.locator(`[data-navigation-item="networks"][data-navigation-variant="${mobile ? "drawer" : "sidebar"}"]`);
    await entry.press("Enter");
    await expect(page).toHaveURL(/\/swarm(\?|$)/);
    const scope = page.getByRole("navigation", { name: "Swarm scope" });
    await expect(scope.getByText("This device")).toHaveAttribute("aria-current", "location");
    await expect(page.getByRole("heading", { name: /^Swarm/ })).toBeVisible();
    if (mobile) await menu.click();
    await expect(entry).toHaveAttribute("aria-current", "page");
    if (mobile) await page.keyboard.press("Escape");
    expect(remote).toEqual([]);
    await scope.getByText("Browse Networks").press("Enter");
    await expect(page).toHaveURL(/\/networks(\?|$)/);
    await expect(scope.getByText("Browse Networks")).toHaveAttribute("aria-current", "location");
    await expect.poll(() => remote.length).toBeGreaterThan(0);
    await page.goBack();
    await expect(scope.getByText("This device")).toHaveAttribute("aria-current", "location");
    await expect(page.getByRole("heading", { name: /^Swarm/ })).toBeVisible();
    await page.goForward();
    await expect(scope.getByText("Browse Networks")).toHaveAttribute("aria-current", "location");
    let release!: () => void;
    const hold = new Promise<void>(resolve => { release = resolve; });
    await page.route("**/v1/agent-network/networks", async route => {
      await hold;
      await route.fulfill({ json: { network_id: "late" } });
    });
    await page.getByRole("button", { name: "Create a Network", exact: true }).click();
    const name = page.getByLabel("Network name", { exact: true });
    await name.fill("Research team");
    await page.getByRole("button", { name: "Join a Network", exact: true }).click();
    await expect(page).toHaveURL(/\/networks\/join(\?|$)/);
    await page.goBack();
    await expect(name).toHaveValue("Research team");
    const creating = page.waitForRequest("**/v1/agent-network/networks");
    await page.getByRole("button", { name: "Create Network", exact: true }).click();
    await creating;
    disableElsewhere();
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(scope).toHaveCount(0);
    const finished = page.waitForEvent("requestfinished", req => req.url().endsWith("/v1/agent-network/networks"));
    release();
    await finished;
    await page.getByRole("heading", { name: /^Swarm/ }).waitFor();
    await expect(page).toHaveURL(/\/swarm(\?|$)/);
    await expect(page.getByText(/Local Swarm agents are still available/)).toBeVisible();
    await expect(networks).toHaveCount(0);
    await expect(page.locator('[data-navigation-item="swarm"]').first()).toBeAttached();
  });
}

for (const viaDevice of [false, true]) {
test(`a completed join refreshes All Networks after ${viaDevice ? "a visit to This device" : "leaving the form"}`, async ({ page }) => {
  const { toggle, save, networks } = await settingsFixture(page, true);
  await toggle.click();
  await save.click();
  await networks.first().click();
  let joined = false;
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: Number(joined),
    local_networks: joined ? [{ network_id: "team", display_name: "New team", can_invite: false }] : [],
  } }));
  let release!: () => void;
  const hold = new Promise<void>(resolve => { release = resolve; });
  await page.route("**/v1/agent-network/join", async route => {
    await hold;
    joined = true;
    await route.fulfill({ json: { network_id: "team" } });
  });
  await page.getByText("Browse Networks", { exact: true }).click();
  await page.getByRole("button", { name: "Join a Network", exact: true }).click();
  await page.getByRole("textbox", { name: "Paste the invite from the owner" }).fill(JSON.stringify({
    network_id: "team", display_name: "New team", invite_id: "invite",
    expires_at: "2099-01-01T00:00:00Z", owner_public_key: "fixture",
    owner_fingerprint_sha256: "a".repeat(64), signature: "fixture",
    mls_welcome: "welcome", mls_ratchet_tree: "tree", mls_material_signature: "test",
  }));
  await page.getByLabel("The full owner fingerprint matches.").check();
  const pending = page.waitForRequest("**/v1/agent-network/join");
  await page.getByRole("button", { name: "Join Network", exact: true }).click();
  await pending;
  if (viaDevice) await page.getByText("This device", { exact: true }).first().click();
  const listed = page.waitForResponse("**/v1/agent-network/status");
  if (viaDevice) await page.getByText("Browse Networks", { exact: true }).click();
  else await page.getByRole("button", { name: "All Networks" }).click();
  await listed;
  await expect(page.getByRole("button", { name: "New team" })).toHaveCount(0);
  release();
  await expect(page.getByRole("button", { name: "New team" })).toBeVisible();
  await expect(page.getByText(/Network saved/)).toBeVisible();
  await expect(page).toHaveURL(/\/networks(\?|$)/);
});
}

test("a stale Settings response cannot restore Networks after a newer save", async ({ page }) => {
  const { toggle, save, networks, release, readsAfterRelease, writes } = await settingsFixture(page, true, true);
  try {
    await toggle.click();
    await save.click();
    await expect.poll(() => writes).toEqual([true]);
    await page.locator('[data-navigation-item="home"][data-navigation-variant="sidebar"]').click();
    await expect(toggle).toHaveCount(0);
    await page.goBack();
    await expect(toggle).toBeChecked();
    await toggle.click();
    await save.click();
    await expect(page.getByText("Settings saved successfully.")).toBeVisible();
    expect(writes).toEqual([true, false]);
    await expect(networks).toHaveCount(0);

    release();
    await expect.poll(readsAfterRelease).toBeGreaterThan(0);
    await expect(networks).toHaveCount(0);
    await expect(toggle).not.toBeChecked();
  } finally {
    release();
  }
});

test("stable Settings keeps Agent Networks disabled", async ({ page }) => {
  const { toggle, networks, writes } = await settingsFixture(page, false);
  await expect(toggle).toBeDisabled();
  await expect(toggle).not.toBeChecked();
  await expect(networks).toHaveCount(0);
  expect(writes).toEqual([]);
});
