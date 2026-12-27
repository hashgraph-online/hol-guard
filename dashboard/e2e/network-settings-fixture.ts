import { expect, type Page } from "@playwright/test";
import { defaultSettingsPayload, emptyInventoryPayload, emptyPoliciesPayload, emptyReceiptsPayload, freeStateSnapshot } from "./fixture-states";

export async function settingsFixture(page: Page, eligible: boolean, delayFirstSave = false) {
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
    toggle: page.getByRole("switch", { name: "Enable Agent Clusters" }),
    save: page.getByRole("button", { name: "Save settings", exact: true }),
    networks: page.locator('[data-navigation-item="clusters"]'),
    disableElsewhere: () => { enabled = false; },
    release: () => { released = true; releaseFirstSave(); },
    readsAfterRelease: () => readsAfterRelease,
    writes,
  };
}

export async function openEnabledNetworks(page: Page) {
  const { toggle, save, networks } = await settingsFixture(page, true);
  await toggle.click();
  await save.click();
  await networks.first().click();
}
