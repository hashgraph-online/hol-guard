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
    release: () => { released = true; releaseFirstSave(); },
    readsAfterRelease: () => readsAfterRelease,
    writes,
  };
}

test("alpha saves Network opt-in and updates the shell immediately", async ({ page }) => {
  const { toggle, save, networks, writes } = await settingsFixture(page, true);
  await expect(toggle).not.toBeChecked();
  await expect(networks).toHaveCount(0);
  await toggle.click();
  await save.click();
  await expect(networks.first()).toBeAttached();
  await toggle.click();
  await save.click();
  await expect(networks).toHaveCount(0);
  expect(writes).toEqual([true, false]);
});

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
