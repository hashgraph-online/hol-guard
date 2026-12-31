import { expect, test, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { freeStateSnapshot } from "./fixture-states";
import { openNetwork, openSection, refreshRuntime } from "./network-enrollment-fixtures";

const device = "device:" + "a".repeat(64);

test("Swarm offers to create or join a first Cluster before adding an agent", async ({ page }) => {
  const { calls } = await openNetwork(page);
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, enrollment_auth: "cloud_dpop_v1", enrollment_available: false,
    networks: 0, local_networks: [],
  } }));
  const swarm = new URL(page.url());
  swarm.pathname = "/swarm";
  await page.goto(swarm.href);
  await page.getByRole("button", { name: "Add an agent", exact: true }).press("Enter");
  await expect(page.getByRole("heading", { name: "Work together in Clusters" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Join a Cluster", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Create a Cluster", exact: true }).press("Enter");
  await expect(page.getByLabel("Cluster name", { exact: true })).toBeVisible();
  expect(calls).toEqual([]);
});

async function markStaleBuild(page: Page) {
  await page.evaluate(() => {
    document.querySelector('meta[name="guard-dashboard-build"]')?.remove();
    const meta = document.createElement("meta");
    meta.name = "guard-dashboard-build";
    meta.content = "old";
    document.head.prepend(meta);
    document.body.dataset.oldPickerDocument = "true";
  });
}

for (const stale of [false, true]) test(`Agents opens the selected Cluster’s app picker (stale build: ${stale})`, async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  const { openTab, stopTools } = await openNetwork(page);
  stopTools();
  await page.route("**/v1/agent-network/status", route => route.fulfill({ headers: { "X-Guard-Dashboard-Build": "new" }, json: {
    enabled: true, enrollment_auth: "cloud_dpop_v1", enrollment_available: false, networks: 3,
    local_networks: [
      { network_id: "alpha", display_name: "Studio", mls_epoch: 1, device_enrollment_ref: device },
      { network_id: "beta", display_name: "Studio", mls_epoch: 2, device_enrollment_ref: "device:" + "b".repeat(64) },
      { network_id: "gamma", display_name: "Pending", mls_epoch_update_required: true, device_enrollment_ref: device },
    ],
  } }));
  await page.reload();
  await openTab("Agents");
  const saves: unknown[] = [];
  let failReadback = stale;
  let releaseRoster!: () => void;
  const firstRead = new Promise<void>(resolve => { releaseRoster = resolve; });
  await page.route("**/v1/agent-network/agents", async route => {
    await firstRead;
    if (route.request().method() === "POST") saves.push(route.request().postDataJSON());
    else if (failReadback && saves.length) {
      failReadback = false;
      return route.fulfill({ status: 503, json: {} });
    }
    const item = { network_id: "beta", agent_id: "local-test", state: "local", provider: "cursor",
      display_name: "This device", fingerprint_prefix: "" };
    return route.fulfill({ json: route.request().method() === "POST" ? item : {
      items: saves.length ? [item] : [], recovery_required: false,
    } });
  });
  await expect(page.getByRole("button", { name: "Add an agent to Studio · alpha" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Add an agent to Pending" })).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  if (stale) await markStaleBuild(page);
  const waitForReload = stale ? page.waitForRequest(request => request.isNavigationRequest() &&
    new URL(request.url()).pathname === "/clusters/beta") : null;
  await page.getByRole("button", { name: "Add an agent to Studio · beta" }).press("Enter");
  if (waitForReload) {
    await waitForReload;
    await expect(page.locator("body")).not.toHaveAttribute("data-old-picker-document", "true");
  }
  await expect(page.getByRole("heading", { name: "Choose your agents" })).toBeFocused();
  // Only the picker should announce the pending app list.
  const announcements = page.locator('[role="status"], [aria-live="polite"], [aria-live="assertive"]');
  await expect(announcements.filter({ hasText: /Waiting for the app list before/ })).toHaveCount(1);
  await expect(announcements.filter({ hasText: /Pair manually|Cloud registration isn’t active|Loading agents|Checking projects/ })).toHaveCount(0);
  releaseRoster();
  await expect(page).toHaveURL(/\/clusters\/beta(?:#|$)/);
  expect(saves).toEqual([]);
  await page.getByRole("button", { name: "Show all apps" }).press("Enter");
  const cursor = page.getByRole("button", { name: "Add Cursor", exact: true });
  await expect(cursor).toBeEnabled();
  await cursor.press("Enter");
  const saved = page.getByRole("status").filter({ hasText: "Cursor added on this device. No files were shared." });
  if (stale) {
    const retry = page.getByRole("button", { name: "Retry app list" });
    await expect(retry).toBeVisible();
    await expect(saved).toHaveCount(0);
    await retry.press("Enter");
  }
  await expect(saved).toBeVisible();
  await expect(page.getByText("Saved on this device", { exact: true })).toBeVisible();
  expect(saves).toEqual([{ network_id: "beta", device_ref: "device:" + "b".repeat(64), local_app: "cursor" }]);
});

test("leaving a loading Cluster does not refocus its picker on a later visit", async ({ page }) => {
  const { openTab } = await openNetwork(page);
  let holdMembership = false;
  let releaseMembership!: () => void;
  const membership = new Promise<void>(resolve => { releaseMembership = resolve; });
  await page.route("**/v1/agent-network/status", async route => {
    if (holdMembership && new URL(route.request().frame().url()).pathname === "/clusters/alpha") {
      await membership;
    }
    return route.fulfill({ headers: { "X-Guard-Dashboard-Build": "new" }, json: {
      enabled: true, enrollment_auth: "cloud_dpop_v1", enrollment_available: false, networks: 1,
      local_networks: [{ network_id: "alpha", display_name: "Labs", mls_epoch: 1, device_enrollment_ref: device }],
    } });
  });
  const saves: unknown[] = [];
  await page.route("**/v1/agent-network/agents", route => {
    if (route.request().method() === "POST") saves.push(route.request().postDataJSON());
    return route.fulfill({ json: { items: [], recovery_required: false } });
  });
  await page.reload();
  await openTab("Agents");
  const shortcut = page.getByRole("button", { name: "Add an agent to Labs" });
  await expect(shortcut).toBeVisible();
  holdMembership = true;
  await markStaleBuild(page);
  const newDocument = page.waitForRequest(request => request.isNavigationRequest() &&
    new URL(request.url()).pathname === "/clusters/alpha");
  await shortcut.press("Enter");
  await newDocument;
  await expect(page.locator("body")).not.toHaveAttribute("data-old-picker-document", "true");
  await expect(page).toHaveURL(/\/clusters\/alpha(?:#|$)/);
  await expect(page.getByText("Checking membership…")).toBeVisible();

  await page.getByRole("button", { name: "All Clusters", exact: true }).click();
  await expect(page).toHaveURL(/\/clusters(?:#|$)/);
  holdMembership = false;
  releaseMembership();
  await page.goBack();
  await expect(page).toHaveURL(/\/clusters\/alpha(?:#|$)/);
  await expect(page.getByRole("button", { name: "Overview · Labs" })).toBeVisible();
  const agents = page.getByRole("navigation", { name: "Cluster sections" }).getByRole("button", { name: "Agents", exact: true });
  await agents.press("Enter");
  await expect(page.getByRole("heading", { name: "Choose your agents" })).toBeVisible();
  await expect(agents).toBeFocused();
  expect(saves).toEqual([]);
});

async function openPicker(page: Page, pauseOnLoad = false) {
  await openNetwork(page);
  let paused = false;
  await page.route("**/v1/agent-network/status", async route => {
    if (pauseOnLoad && !paused) {
      paused = true;
      await page.clock.pauseAt(new Date("2026-01-01T00:01:00Z"));
    }
    return route.fulfill({ json: {
      enabled: true, enrollment_auth: "cloud_dpop_v1", enrollment_available: false, networks: 1,
      local_networks: [{ network_id: "alpha", display_name: "Labs", mls_epoch: 1, device_enrollment_ref: device }],
    } });
  });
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
  await expect(page.getByText(/Cloud registration isn’t active/)).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Add Cursor", exact: true })).toHaveCount(0);
  return { add, release };
}

test("a successful save waits for an app-list match without posting again", async ({ page }) => {
  const { add, release } = await openPicker(page);
  release();
  const saves: unknown[] = [];
  let readbacks = 0;
  let visibleInRoster = false;
  const item = { network_id: "alpha", agent_id: "local-test", state: "local", provider: "codex",
    display_name: "This device", fingerprint_prefix: "" };
  await page.route("**/v1/agent-network/agents", route => {
    if (route.request().method() === "POST") {
      saves.push(route.request().postDataJSON());
      return route.fulfill({ status: 201, json: item });
    }
    if (saves.length) readbacks++;
    return route.fulfill({ json: { items: visibleInRoster ? [item] : [], recovery_required: false } });
  });

  await add.press("Enter");
  await expect.poll(() => readbacks).toBe(1);
  await expect(page.getByText(/Waiting for the app list to confirm Codex/)).toBeVisible();
  await expect(add).toBeDisabled();
  await expect(page.getByRole("button", { name: "Add Cursor", exact: true })).toBeEnabled();
  await expect(page.getByText(/Codex added on this device/)).toHaveCount(0);
  const retry = page.getByRole("button", { name: "Retry app list" });
  await expect(retry).toBeEnabled();
  visibleInRoster = true;
  await retry.press("Enter");
  await expect(page.getByText(/Codex added on this device/)).toBeVisible();
  await expect(page.getByText("Saved on this device", { exact: true })).toBeVisible();
  await expect(retry).toHaveCount(0);
  expect(readbacks).toBe(2);
  expect(saves).toEqual([{ network_id: "alpha", device_ref: device, local_app: "codex" }]);
});

test("joining cannot pull focus back to Overview during an app save", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-01-01T00:00:00Z") });
  const { add, release } = await openPicker(page, true);
  const saves: unknown[] = [];
  let finish!: () => void;
  const pending = new Promise<void>(resolve => { finish = resolve; });
  const item = { network_id: "alpha", agent_id: "local-test", state: "local", provider: "codex",
    display_name: "This device", fingerprint_prefix: "" };
  await page.route("**/v1/agent-network/agents", async route => {
    if (route.request().method() === "POST") {
      await pending;
      saves.push(route.request().postDataJSON());
      return route.fulfill({ status: 201, json: item });
    }
    return route.fulfill({ json: { items: saves.length ? [item] : [], recovery_required: false } });
  });
  const heading = page.getByRole("heading", { name: "Codex", exact: true });
  try {
    // Moving to a button before the picker paints must cancel heading focus.
    await add.focus();
    await page.clock.runFor(40);
    await expect(add).toBeFocused();
    // Hold the save through the delayed Overview announcement.
    await add.press("Enter");
    await expect(add).toBeDisabled();
    await page.clock.runFor(200);
    await expect(page.getByRole("heading", { name: "Choose your agents" })).not.toBeFocused();
    finish();
    await expect(heading).toBeFocused();
    await expect(page.getByText("Saved on this device", { exact: true })).toBeVisible();
    expect(saves).toEqual([{ network_id: "alpha", device_ref: device, local_app: "codex" }]);
  } finally {
    finish();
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

test("opening History again retries a failed read instead of hiding it", async ({ page }) => {
  await openNetwork(page);
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, enrollment_auth: "cloud_dpop_v1", networks: 1,
    local_networks: [{ network_id: "alpha", display_name: "Labs", mls_epoch: 1, can_invite: true, device_enrollment_ref: device }],
  } }));
  let audits = 0;
  await page.route("**/v1/agent-network/audit*", route => {
    audits += 1;
    return audits < 3 ? route.fulfill({ status: 503, json: {} }) : route.fulfill({ json: { items: [] } });
  });
  await openSection(page, "History");
  const failure = page.getByText("Guard could not read local Cluster audit.");
  await expect(failure).toBeVisible();
  await openSection(page, "History");
  await expect.poll(() => audits).toBe(2);
  await expect(failure).toBeVisible();
  await openSection(page, "History");
  await expect(failure).toHaveCount(0);
});

test("reviewing key access moves focus to the Access tab", async ({ page }) => {
  await openNetwork(page);
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, enrollment_auth: "cloud_dpop_v1", networks: 1, local_networks: [{ network_id: "alpha", display_name: "Labs",
      mls_epoch: 1, mls_epoch_update_required: true, can_invite: true, device_enrollment_ref: device }],
  } }));
  await page.goto("/clusters/alpha?guardDaemon=http://127.0.0.1:4175");
  await page.getByRole("button", { name: "Review access" }).press("Enter");
  await expect(page.getByRole("button", { name: "Access", exact: true })).toBeFocused();
});

test("a search stays clearable when the Cluster shrinks", async ({ page }) => {
  await openNetwork(page);
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, enrollment_auth: "cloud_dpop_v1", networks: 1,
    local_networks: [{ network_id: "alpha", display_name: "Labs", mls_epoch: 1, device_enrollment_ref: device }],
  } }));
  let count = 7;
  await page.route("**/v1/agent-network/agents", route => route.fulfill({ json: { recovery_required: false,
    items: Array.from({ length: count }, (_, index) => ({ network_id: "alpha", agent_id: `agent-${index}`, state: "paired",
      provider: "codex", display_name: `Worker ${index}`, fingerprint_prefix: `abcd${index}` })) } }));
  await page.goto("/clusters/alpha?guardDaemon=http://127.0.0.1:4175");
  const search = page.getByRole("searchbox", { name: "Search this Cluster" });
  await search.fill("Worker 6");
  count = 6;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByText("0 of 6 shown")).toBeVisible();
  await search.fill("");
  await expect(page.getByRole("list", { name: "Cluster agents" }).getByRole("listitem")).toHaveCount(6);
});

test("reviewing a request keeps the unsent note in Context", async ({ page }) => {
  await openNetwork(page);
  let recipients = [{ key_id: "peer", uaid: "uaid:aid:design" }];
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, enrollment_auth: "cloud_dpop_v1", networks: 1, local_networks: [{ network_id: "alpha", display_name: "Labs",
      mls_epoch: 1, can_invite: true, device_enrollment_ref: device, context_recipients: recipients }],
  } }));
  await page.route("**/v1/agent-network/context/proposals", route => route.fulfill({ json: { items: [] } }));
  await page.goto("/clusters/alpha?guardDaemon=http://127.0.0.1:4175");
  await openSection(page, "Context");
  await page.getByRole("textbox", { name: /^Context/ }).fill("Keep the retry limit at three");
  recipients = [];
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  const note = page.getByRole("textbox", { name: "Unsent note" });
  await expect(note).toHaveValue("Keep the retry limit at three");
  await page.getByRole("button", { name: "Review a request" }).click();
  await expect(page.getByRole("heading", { name: "Invite a member" })).toBeFocused();
  await expect(note).toBeHidden();
  await openSection(page, "Context");
  await expect(note).toHaveValue("Keep the retry limit at three");
});

for (const switched of [false, true]) test(`an app note keeps its source after reviewing access (switch workspace: ${switched})`, async ({ page }) => {
  await page.clock.install();
  await openNetwork(page);
  let workspace = "first";
  await page.route("**/v1/runtime**", route => route.fulfill({ json: {
    ...freeStateSnapshot, cloud_state: "paired_active", cloud_workspace_id: workspace,
    cloud_user_profile: { display_name: "River", email: "same", avatar_url: "" },
  } }));
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, enrollment_auth: "cloud_dpop_v1", networks: 1, local_networks: [{ network_id: "alpha", display_name: "Labs",
      mls_epoch: 1, can_invite: true, device_enrollment_ref: device,
      context_recipients: [{ key_id: "peer", uaid: "uaid:aid:design" }] }],
  } }));
  await page.route("**/v1/agent-network/context/proposals", route => route.fulfill({ json: { items: [] } }));
  await page.route("**/v1/agent-network/agents", route => route.fulfill({ json: { recovery_required: false, items: [
    { network_id: "alpha", agent_id: "local-codex", state: "local", provider: "codex", display_name: "This device", fingerprint_prefix: "" },
  ] } }));
  const ready = JSON.parse(readFileSync(new URL("../src/context-assistance/fixtures/intent-state.json", import.meta.url), "utf8")).native_test.ready_observation;
  const preferences = { ...ready.preferences, features: { ...ready.preferences.features, agent_context: true, shared_agents: true },
    storage: { ...ready.preferences.storage, mode: "sqlite" } };
  await page.route(/\/v1\/context-assistance(?:\/installations)?$/, route => route.fulfill({ json: {
    ...ready, preferences, effective_preferences: preferences, capabilities: { shared_agents: true, private_persistence: true },
    runtime: { ...ready.runtime, shared_compile_verified: true, persistence_compile_verified: true },
  } }));
  const revision = { epoch: "e".repeat(64), version: "1" };
  const scope = { workspace: "/projects/Design", app: "codex", scope_id: "selected", sources: [], policy_revision: "f".repeat(64),
    sharing: { mode: "shared_broker", client_lease_seconds: 300, notes: { read: true, propose: true, documents: 1, revision } },
    network_context_admission: true, revoked: false, retained_contexts: 0 };
  const note = { proposal_id: "suggestion", connection_id: null, state: "admitted", basis_snapshot: "a".repeat(64),
    expected: revision, basis: {}, data_role: true };
  let verified = true;
  await page.route("**/v1/context-assistance/workspace", route => {
    const { action } = route.request().postDataJSON().input;
    if (action === "proposal" && !verified) return route.fulfill({ status: 503, json: { code: "context_unavailable" } });
    return route.fulfill({ json: { schema: "guard-cigar-workspace-result.v1", data_role: true, result: {
      agent_sessions: [], scopes: [scope], scope, proposals: [{ ...note, documents: 1, bytes: 12 }],
      proposal: { ...note, documents: [{ id: "note:one", text: "Retry thrice", start_line: 1 }], current_documents: null,
        current_revision: revision, approved_addition_id: "note:one", approval_grant: false, source_access: "available", source_states: [] },
    } } });
  });
  await page.goto("/clusters/alpha?guardDaemon=http://127.0.0.1:4175");
  await page.getByRole("button", { name: "Manage Codex", exact: true }).click();
  const suggestions = page.getByRole("button", { name: "Review suggestions from Codex" });
  const connect = page.getByRole("button", { name: "Connect Codex to a project" });
  await expect(suggestions.or(connect)).toBeVisible();
  if (await connect.isVisible()) await connect.click();
  await suggestions.click();
  await page.getByRole("button", { name: "Review suggestion 1" }).click();
  await page.getByRole("button", { name: "Use approved note" }).click();
  verified = false;
  await page.getByRole("button", { name: "Draft a Cluster message" }).click();
  const retry = page.getByRole("button", { name: "Check note again" });
  await expect(retry).toBeVisible();
  await openSection(page, "Access");
  await expect(retry).toBeHidden();
  if (switched) {
    workspace = "second";
    verified = true;
    await refreshRuntime(page);
    await expect(retry).toHaveCount(0);
    await openSection(page, "Context");
    await expect(page.getByRole("textbox", { name: /^Context/ })).toHaveValue("");
    await expect(page.getByText(/Opened from|Project access changed|Retry thrice/)).toHaveCount(0);
    return;
  }
  await openSection(page, "Context");
  await expect(page.getByText(/^Opened from Codex/)).toBeVisible();
  verified = true;
  await retry.click();
  await expect(page.getByRole("textbox", { name: /^Context|Unsent note/ })).toHaveValue("Retry thrice");
});
