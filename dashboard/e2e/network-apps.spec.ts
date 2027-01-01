import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import { defaultSettingsPayload, freeStateSnapshot } from "./fixture-states";
import { enrollFixture, openNetwork, runtimeId } from "./network-enrollment-fixtures";
import { PROTECTION_CHECK_IDS } from "../src/protection-health";

test("device history shows recent decisions first and reveals full references on demand", async ({ page }) => {
  const { openTab } = await openNetwork(page);
  const items = Array.from({ length: 26 }, (_, i) => ({
    event_id: String(i), at: "2026-01-01T01:00:00Z", target_digest: "a".repeat(64),
    action: "context_send", outcome: i ? "cancelled" : "approved",
  }));
  await page.route("**/agent-network/audit", route => route.fulfill({ json: { items, recovery_required: false } }));
  await openTab("History");
  await expect(page.getByText("Cancelled before sending")).toHaveCount(25);
  await expect(page.getByText("Approved for sending")).toHaveCount(0);
  await page.getByRole("button", { name: "Show older decisions" }).press("Enter");
  const oldest = page.getByRole("listitem").filter({ hasText: "Approved for sending" });
  await expect(oldest.locator("code")).toBeHidden();
  await oldest.locator("summary").press("Enter");
  await expect(oldest.locator("code")).toHaveText("a".repeat(64));
  for (const width of [375, 1280]) {
    await page.setViewportSize({ width, height: 812 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  }
});

test("device selection and removal stay scoped when session discovery is unavailable", async ({ page }) => {
  const { openTab } = await openNetwork(page);
  const networks = ["Design", "Research"].map((display_name, i) => ({
    display_name, network_id: "room" + i, device_enrollment_ref: "device:" + String(i).repeat(64),
  }));
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, enrollment_auth: "cloud_dpop_v1", networks: 2, local_networks: networks,
  } }));
  await page.route("**/v1/swarm", route => route.abort());
  await page.route("**/v1/agent-network/agents", route => route.fulfill({ json: {
    recovery_required: false, items: networks.map(n => ({ agent_id: "app-" + n.network_id, network_id: n.network_id,
      state: "local", provider: "codex", display_name: "This device", fingerprint_prefix: "" })),
  } }));
  await page.reload();
  await openTab("Agents");
  await page.getByLabel("Cluster for registration").selectOption("room1");
  await expect(page.getByRole("region", { name: "Add an agent to a Cluster" }).getByText("This device · Research", { exact: true })).toBeVisible();
  for (const n of networks) await expect(page.getByRole("button", {
    name: "Remove from Cluster · Codex · " + n.display_name, exact: true,
  })).toBeVisible();
});

for (const gated of [false, true]) test("a closed app can open a private project without sharing files or starting a task, approval " + gated, async ({ page }) => {
  const { calls } = await openNetwork(page);
  const ready = JSON.parse(readFileSync(new URL("../src/context-assistance/fixtures/intent-state.json", import.meta.url), "utf8")).native_test.ready_observation;
  const preferences = { ...ready.preferences, features: { ...ready.preferences.features, agent_context: true, shared_agents: true },
    storage: { ...ready.preferences.storage, mode: "sqlite" } };
  if (gated) await page.route("**/v1/settings", route => route.fulfill({ json: {
    ...defaultSettingsPayload,
    settings: { ...defaultSettingsPayload.settings, network_alpha_eligible: true, experimental_agent_networks_enabled: true,
      context_assistance: preferences, context_assistance_requested: preferences,
      approval_gate: { enabled: true, configured: true, cooldown_seconds: 0, totp_enabled: false } },
  } }));
  await page.setViewportSize({ width: 375, height: 812 });
  let sharing = false;
  let reads = 0;
  await page.route(/\/v1\/context-assistance(?:\/installations)?$/, route => route.fulfill({ json: {
    ...ready, preferences, effective_preferences: { ...preferences, features: { ...preferences.features, shared_agents: sharing } },
    capabilities: { shared_agents: true, private_persistence: true },
    runtime: { ...ready.runtime, shared_compile_verified: true, persistence_compile_verified: true },
  } }));
  const workspace = "/projects/Design";
  await page.route("**/v1/context-assistance/folders", route => {
    reads++;
    return route.fulfill({ json: {
      schema: "guard-context-folders.v1", path: workspace, home: "/projects", parent: "/projects", name: "Design",
      separator: "/", project: true, places: [], roots: [], entries: [], truncated: false,
    } });
  });
  const scope = { workspace, app: "codex", scope_id: "selected", sources: [], policy_revision: "f".repeat(64),
    sharing: { mode: "shared_broker", client_lease_seconds: 300, notes: { read: gated, propose: gated, documents: 0, revision: null } },
    network_context_admission: true, revoked: false, retained_contexts: 0 };
  const grants: unknown[] = [];
  const result = (result: unknown) => ({ json: { schema: "guard-cigar-workspace-result.v1", data_role: true, result } });
  let stale = true;
  let revoked = false;
  let removals = 0;
  await page.route("**/v1/context-assistance/workspace-access", route => {
    const input = route.request().postDataJSON().input;
    if (input.action === "cluster_draft") return route.fulfill(result({ revision: "0".repeat(64), message: "", unconfirmed: false }));
    expect(input).toEqual({ action: "revoke", scope_id: scope.scope_id });
    expect(revoked).toBe(true);
    removals++;
    revoked = false;
    return route.fulfill(result({ revoked: true, scope_id: scope.scope_id }));
  });
  await page.route("**/v1/context-assistance/workspace", route => route.fulfill(result({
    agent_sessions: [], proposals: [], scope,
    scopes: grants.length ? [revoked ? { ...scope, revoked: true } : stale ? { ...scope, app: "cursor" } : scope] : [],
  })));
  await page.route("**/v1/context-assistance/workspace-grant", route => {
    if (revoked) return route.fulfill({ status: 409, json: { code: "context_scope_denied" } });
    if (gated && route.request().postDataJSON().approval_password !== "fixture valid") {
      return route.fulfill({ status: 403, json: { error: "approval_gate_denied", message: "Try your approval again." } });
    }
    grants.push(route.request().postDataJSON().input);
    return route.fulfill(result(scope));
  });
  const device = "device:" + "a".repeat(64);
  const item = { network_id: "alpha", agent_id: "local-test", state: "local", provider: "codex",
    display_name: "This device", fingerprint_prefix: "" };
  let added = false;
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, enrollment_auth: "cloud_dpop_v1", enrollment_available: false, networks: 1,
    local_networks: [{ network_id: "alpha", display_name: "Labs", can_invite: true, mls_epoch: 1, device_enrollment_ref: device }],
  } }));
  await page.route("**/v1/swarm", route => route.fulfill({ json: {
    schema: "guard-swarm-snapshot.v1", epoch: "one", observed_at_ms: 1, agents: [],
    adapters: [],
    discovery: { state: "ready", limited: false, detail: "" },
  } }));
  await page.route("**/v1/agent-network/agents", route => {
    if (route.request().method() === "POST") {
      expect(route.request().postDataJSON()).toEqual({ network_id: "alpha", device_ref: device, local_app: "codex" });
      added = true;
      return route.fulfill({ status: 201, json: item });
    }
    return route.fulfill({ json: { items: added ? [item] : [], recovery_required: false } });
  });
  await page.route("**/v1/agent-network/agents/local-test/revoke", route => {
    added = false;
    return route.fulfill({ json: { agent_id: item.agent_id, state: "revoked" } });
  });
  await page.goto("/clusters/alpha?guardDaemon=http://127.0.0.1:4175");
  const open = page.getByRole("button", { name: "Add an agent" });
  await open.click();
  const add = page.getByRole("button", { name: "Add Codex", exact: true });
  await add.press("Enter");
  await expect(page.getByText("Saved on this device", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Codex", exact: true })).toBeFocused();
  await expect(add).toHaveCount(0);
  await page.reload();
  await page.getByRole("button", { name: "Manage Codex", exact: true }).press("Enter");
  await expect(page.getByRole("heading", { name: "Codex", exact: true })).toBeFocused();
  const setup = page.getByRole("button", { name: "Set up a project for Codex" });
  await setup.click();
  await expect(page.getByText(/Turn on “Share context/)).toBeVisible();
  expect(reads).toBe(0);
  sharing = true;
  await setup.press("Enter");
  const use = page.getByRole("button", { name: "Use this folder" });
  await use.click();
  await expect(page.getByText(workspace, { exact: true })).toBeVisible();
  const readNotes = page.getByRole("radio", { name: /^Read without replying/ });
  const suggest = page.getByRole("radio", { name: /^Read and reply/ });
  const noNotes = page.getByRole("radio", { name: /^Keep notes off/ });
  await expect(page.getByRole("button", { name: "Use project for Codex" })).toBeDisabled();
  await suggest.check();
  await readNotes.check();
  await expect(suggest).not.toBeChecked();
  await page.route("**/v1/agent-network/agents", route => route.fulfill({ status: 503, json: {} }), { times: 1 });
  const refreshed = page.waitForResponse(response => response.url().endsWith("/agent-network/agents"));
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await refreshed;
  const picker = page.getByRole("region", { name: "Local agent projects" });
  const retry = picker.getByRole("button", { name: "Retry app list" });
  await expect(retry).toBeVisible();
  await expect(picker.getByText(/Waiting for (the )?app list/)).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Use project for Codex" })).toBeDisabled();
  await retry.click();
  await expect(page.getByRole("button", { name: "Use project for Codex" })).toBeEnabled();
  await expect(page.getByText(workspace, { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Cancel project setup" }).click();
  await expect(setup).toBeFocused();
  expect(grants).toEqual([]);
  await setup.click();
  await use.click();
  await expect(readNotes).not.toBeChecked();
  if (gated) {
    await suggest.check();
  } else {
    await noNotes.check();
  }
  await page.getByRole("button", { name: "Use project for Codex" }).click();
  if (gated) {
    const proof = page.getByRole("dialog");
    await expect(proof).toContainText("suggest new notes");
    const field = proof.locator("input[type=password]");
    await field.fill("fixture invalid");
    await proof.getByRole("button", { name: "Use project for Codex" }).click();
    await expect(proof.getByText("Try your approval again.")).toBeVisible();
    await field.fill("fixture valid");
    await proof.getByRole("button", { name: "Use project for Codex" }).click();
  }
  const review = page.getByRole("button", { name: /Review notes for/ });
  const refresh = page.getByRole("button", { name: "Refresh projects" });
  await expect(refresh).toBeVisible();
  await expect(review).toHaveCount(0);
  if (!gated) {
    revoked = true;
    await refresh.click();
    await expect(page.getByText(workspace, { exact: true })).toBeVisible();
    expect(grants).toHaveLength(1);
    expect(removals).toBe(0);
    await page.getByRole("button", { name: "Remove inactive entry" }).click();
    await expect(page.getByRole("button", { name: "Use project for Codex" })).toBeEnabled();
    expect(removals).toBe(1);
    expect(grants).toHaveLength(1);
    await page.getByRole("button", { name: "Use project for Codex" }).click();
    await expect(refresh).toBeVisible();
  }
  stale = false;
  await refresh.click();
  const connect = page.getByRole("button", { name: "Connect Codex to a project", exact: true });
  await expect(page.getByRole("heading", { name: "Connect Codex", exact: true })).toBeFocused();
  await page.getByRole("button", { name: "Hide connection", exact: true }).press("Enter");
  await expect(connect).toBeEnabled();
  await expect(review).toBeEnabled();
  expect(grants).toEqual(Array(gated ? 1 : 2).fill({ action: "grant", app: "codex", workspace, sources: [],
    ...(gated ? { shared_notes: { read: true, propose: true } } : {}) }));
  await page.route("**/v1/context-assistance/workspace", route =>
    route.fulfill({ status: 503, json: {} }), { times: 1 });
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  const retryProjects = picker.getByRole("button", { name: "Retry project list" });
  await expect(retryProjects).toBeVisible();
  await expect(connect).toHaveCount(0);
  await expect(review).toHaveCount(0);
  await expect(setup).toHaveCount(0);
  await retryProjects.press("Enter");
  await expect(review).toBeEnabled();
  if (gated) {
    const writes: string[] = [];
    page.on("request", request => {
      if (/workspace-(grant|access)$/.test(request.url())) writes.push(request.url());
    });
    await connect.press("Enter");
    const heading = page.getByRole("heading", { name: "Connect Codex", exact: true });
    await expect(heading).toBeFocused();
    await expect(heading).toBeInViewport();
    await expect(page).toHaveURL(/\/clusters\/alpha/);
    expect(page.url()).not.toMatch(/Design|codex|connect-app|selected/i);
    expect(writes).toEqual([]);
    await page.getByRole("button", { name: "Hide connection", exact: true }).press("Enter");
    await expect(connect).toBeEnabled();
  }
  revoked = true;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(setup).toBeEnabled();
  await expect(connect).toHaveCount(0);
  await expect(review).toHaveCount(0);
  expect(grants).toHaveLength(gated ? 1 : 2);
  await expect(page).toHaveURL(/clusters\/alpha/);
  await page.getByRole("button", { name: "Remove from Cluster" }).click();
  await page.getByRole("button", { name: "Remove Codex", exact: true }).click();
  await expect(add).toBeEnabled();
  expect(added).toBe(false);
  expect(calls).toEqual([]);
});

for (const save of [true, false]) test(`device ${save ? "setup" : "draft"} before starting an app`, async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  const { calls, openTab } = await openNetwork(page);
  const empty = (route: import("@playwright/test").Route) => route.fulfill({ json: {
    schema: "guard-swarm-snapshot.v1", epoch: "one", observed_at_ms: 1, adapters: [], agents: [],
    discovery: { state: "ready", limited: false, detail: "" },
  } });
  await page.route("**/v1/swarm", empty);
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Add an agent to a Cluster" });
  await expect(panel.getByRole("button", { name: "Open Swarm" })).toHaveCount(0);
  await expect(panel.getByLabel("Managed agent")).toHaveCount(0);
  await expect(panel.getByText(/Set up a device profile/i)).toBeVisible();
  await expect(page.getByRole("button", { name: "Set up or manage profiles" })).toBeVisible();
  await openTab("Your Clusters");
  await page.getByRole("button", { name: "Labs", exact: true }).click();
  await openTab("Agents");
  const profiles = page.getByRole("region", { name: "Device profiles" });
  await expect(profiles).toBeVisible();
  const scope = "a".repeat(64);
  const requests: unknown[] = [];
  await page.route("**/broker/pair", route => {
    const request = route.request().postDataJSON();
    requests.push(request);
    return route.fulfill({ json: { scope, profiles: request.action === "setup" ? [
      { id: "c0818314-058f-42bc-a327-dc2341debffe", name: "River", thisDevice: true, isDefault: true },
    ] : [],
      account: { account_suffix: "11223344", workspace_suffix: "55667788" } } });
  });
  const setup = profiles.getByRole("button", { name: "Set up or manage profiles" });
  for (let i = 0; i < 12 && !await setup.evaluate(el => el === document.activeElement); i++)
    await page.keyboard.press("Tab");
  await expect(setup).toBeFocused();
  await page.keyboard.press("Enter");
  await profiles.getByLabel("Work name").fill("River");
  await expect(profiles.getByRole("button", { name: "Set up this device" })).toBeEnabled();
  await expect(profiles).toContainText("Your agent apps can stay closed");
  if (save) {
    await profiles.getByRole("button", { name: "Set up this device" }).press("Enter");
    await expect(profiles.getByRole("status")).toContainText("Device connected");
  }
  await expect(panel.getByLabel("Managed agent")).toHaveCount(0);
  await page.unroute("**/v1/swarm", empty);
  await panel.getByRole("button", { name: "Refresh agents" }).press("Enter");
  await expect(panel.getByLabel("Managed agent")).toBeVisible();
  await expect(panel.getByLabel("Cluster for registration")).toHaveValue("alpha");
  if (save) await expect(profiles.getByRole("button", { name: "Devices for River" })).toBeVisible();
  else await expect(profiles.getByLabel("Work name")).toHaveValue("River");
  const list = { action: "list", profile_version: 1 };
  expect(requests).toEqual(save ? [list, { action: "setup", profile_version: 1, scope, name: "River" }] : [list]);
  expect(calls).toEqual([]);
});

test("session guidance only suggests tools Swarm can start here", async ({ page }) => {
  const { calls, openTab } = await openNetwork(page);
  const adapters = [
    { id: "grok", label: "Grok CLI", installed: true, launch_supported: false, detail: "" },
    { id: "codex", label: "Codex", installed: false, launch_supported: true, detail: "" },
  ];
  await page.route("**/v1/swarm", route => route.fulfill({ json: {
    schema: "guard-swarm-snapshot.v1", epoch: "one", observed_at_ms: 1, adapters, agents: [],
    discovery: { state: "ready", limited: false, detail: "" },
  } }));
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Add an agent to a Cluster" });
  await expect(panel).toContainText("Set up a device profile");
  await expect(panel).not.toContainText("start a session");
  adapters[1].installed = true;
  await panel.getByRole("button", { name: "Refresh agents" }).click();
  await expect(panel).toContainText("Start a local task with Codex");
  await expect(panel).not.toContainText("Grok CLI");
  expect(calls).toEqual([]);
});

test("returning to Guard drops a stopped session without losing the registration draft", async ({ page }) => {
  const { calls, openTab } = await openNetwork(page);
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Add an agent to a Cluster" });
  const picker = panel.getByLabel("Managed agent");
  await expect(picker).toBeVisible();
  await panel.getByLabel("Agent name", { exact: true }).fill("River");
  await page.evaluate(() => window.dispatchEvent(new Event("blur")));
  await page.route("**/v1/swarm", route => route.fulfill({ json: {
    schema: "guard-swarm-snapshot.v1", epoch: "two", observed_at_ms: 2, adapters: [], agents: [],
    discovery: { state: "ready", limited: false, detail: "" },
  } }), { times: 1 });
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(panel.getByText(/Set up a device profile/i)).toBeVisible();
  await expect(picker).toHaveCount(0);
  await panel.getByRole("button", { name: "Refresh agents" }).click();
  await expect(panel.getByLabel("Agent name", { exact: true })).toHaveValue("River");
  expect(calls).toEqual([]);
});

test("similar Cluster names stay distinct through agent setup", async ({ page }) => {
  const { calls, openTab } = await openNetwork(page);
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, enrollment_auth: "cloud_dpop_v1", networks: 2, local_networks: [
      { network_id: "alpha", display_name: "Labs", can_invite: true },
      { network_id: "beta", display_name: "Ｌabs", can_invite: true },
    ],
  } }));
  await page.reload();
  await page.getByRole("button", { name: "Ｌabs · beta", exact: true }).click();
  await openTab("Agents");
  const destination = page.getByLabel("Cluster for registration");
  await expect(destination).toHaveValue("beta");
  await expect(destination.locator("option:checked")).toHaveText("Ｌabs · beta");
  await expect(destination).toBeDisabled();
  expect(calls).toEqual([]);
});

test("similar local names keep distinct session choices", async ({ page }) => {
  const { calls, openTab } = await openNetwork(page, "manual", "codex");
  await openTab("Agents");
  const picker = page.getByLabel("Managed agent");
  await expect(picker.locator("option")).toHaveText(["Choose an agent", "Local · codex · managed", "LOCAL · codex · second"]);
  await picker.selectOption({ index: 2 });
  await expect(picker).toHaveValue("sha256:" + "c".repeat(64));
  expect(calls).toEqual([]);
});

test("same-name sessions show the selected local tool before any purchase", async ({ page }) => {
  const { calls, openTab } = await openNetwork(page, "manual", "claude-code");
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Add an agent to a Cluster" });
  const picker = panel.getByLabel("Managed agent");
  await expect(picker.locator("option")).toHaveText(["Choose an agent", "Local · Codex", "Local · Claude Code"]);
  await expect(picker).toHaveValue("");
  await picker.selectOption({ label: "Local · Claude Code" });
  await panel.getByLabel("Cluster for registration").selectOption("alpha");
  await panel.getByLabel("Agent name", { exact: true }).fill("River");
  await panel.getByRole("button", { name: "Get registration quote" }).click();
  await expect(panel.getByText("Local session: Local · Claude Code", { exact: true })).toBeVisible();
  expect(calls).toEqual([{ action: "quote", body: { agent_ref: "sha256:" + "c".repeat(64), network_id: "alpha" } }]);
});

test("session lookup failure clears stale runs and retries without a registration", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  const { calls, openTab } = await openNetwork(page);
  await page.route("**/v1/runtime**", route => route.fulfill({ json: {
    ...freeStateSnapshot, managed_installs: [{ harness: "codex", active: true }],
  } }));
  await page.reload();
  await openTab("Agents");
  const checks = page.getByRole("region", { name: "Local app checks" });
  const panel = page.getByRole("region", { name: "Add an agent to a Cluster" });
  await expect(panel.getByLabel("Managed agent")).toBeVisible();
  await page.route("**/v1/swarm", route => route.fulfill({ status: 503, json: {} }), { times: 1 });
  await panel.getByRole("button", { name: "Refresh agents" }).click();
  await expect(panel.getByRole("alert")).toContainText("couldn’t load your connected apps");
  await expect(panel.getByLabel("Managed agent")).toHaveCount(0);
  await expect(panel.getByText("Check saved registration")).toHaveCount(0);
  await expect(checks).not.toContainText("1 managed session");
  await panel.getByRole("button", { name: "Refresh agents" }).click();
  await expect(checks).toContainText("1 managed session");
  await expect(checks).not.toContainText("private");
  await expect(panel.getByLabel("Managed agent")).toBeVisible();
  expect(calls).toEqual([]);
});

test("restoring a paid receipt also refreshes local session counts", async ({ page }) => {
  const { calls, openTab, panel } = await enrollFixture(page, "pending");
  await expect(panel.getByLabel("Registration ID")).toHaveValue(runtimeId);
  await page.route("**/v1/runtime**", route => route.fulfill({ json: {
    ...freeStateSnapshot, managed_installs: [{ harness: "codex", active: true }],
  } }));
  await page.reload();
  await openTab("Agents");
  await expect(panel.getByLabel("Registration ID")).toHaveValue(runtimeId);
  const checks = page.getByRole("region", { name: "Local app checks" });
  await expect(checks).toContainText("1 managed session");
  await page.route("**/v1/swarm", route => route.fulfill({ status: 503, json: {} }), { times: 1 });
  await panel.getByRole("button", { name: "Check saved registration" }).click();
  await expect(panel.getByLabel("Registration ID")).toHaveValue(runtimeId);
  await expect(checks).not.toContainText("1 managed session");
  await expect(panel.getByRole("status").filter({ hasText: "couldn’t load your connected apps" })).toBeVisible();
  const before = calls.slice();
  await panel.getByRole("button", { name: "Refresh agents" }).click();
  await expect(checks).toContainText("1 managed session");
  await expect(panel.getByText(/couldn’t load your connected apps/)).toHaveCount(0);
  await expect(panel.getByLabel("Registration ID")).toHaveValue(runtimeId);
  expect(calls).toEqual(before);
  expect(calls.filter(c => c.action === "register")).toHaveLength(1);
});

test("healthy hooks in Watch mode are never shown as protected", async ({ page }) => {
  const { calls, openTab } = await openNetwork(page);
  const checks = PROTECTION_CHECK_IDS.map(check_id => ({ check_id, status: "pass", reason_code: check_id + "_verified" }));
  const apps = ["muse", "grok"].map(harness => ({ harness, checks }));
  for (const posture of [
    { harnesses_in_watch: ["muse"] },
    { harness_postures: { muse: "watch" } },
    { protection_posture: "watch", harness_postures: { grok: "protected" } },
  ]) {
    await page.route("**/v1/runtime**", route => route.fulfill({ json: {
      ...freeStateSnapshot, ...posture,
      managed_installs: apps.map(({ harness }) => ({ harness, active: true })),
      protection_health: { schema_version: "guard.protection-health.v1", checks, apps },
    } }));
    await page.reload();
    await openTab("Agents");
    const rows = page.getByRole("region", { name: "Local app checks" }).getByRole("listitem");
    const watched = rows.filter({ hasText: "Muse Code" });
    await expect(watched).toContainText("Watch · records only");
    await expect(watched).not.toContainText("Protected");
    await expect(rows.filter({ hasText: "Grok CLI" })).toContainText("Protected");
    await page.unroute("**/v1/runtime**");
  }
  expect(calls).toEqual([]);
});

test("desktop apps do not inherit terminal access or become managed sessions", async ({ page }) => {
  const { calls, openTab } = await openNetwork(page);
  const disclosures: string[] = [];
  page.on("request", request => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/v1/agent-network/context/") && request.method() !== "GET") disclosures.push(path);
  });
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, enrollment_auth: "cloud_dpop_v1",
    networks: 1, local_networks: [{ network_id: "alpha", display_name: "Labs", can_invite: true }],
    desktop_apps: ["muse", "grok_bot", "muse", "unexpected-label"],
  } }));
  await page.route("**/v1/runtime**", route => route.fulfill({ json: { ...freeStateSnapshot, managed_installs: [] } }));
  for (const width of [375, 1280]) {
    await page.setViewportSize({ width, height: 812 });
    await page.reload();
    await openTab("Agents");
    const desktop = page.getByRole("region", { name: "Desktop apps" });
    await expect(desktop.getByRole("listitem")).toHaveText(["Muse", "Grok Bot"]);
    await expect(desktop).toContainText("Guard can’t connect these desktop apps yet");
    await expect(desktop.getByRole("button", { name: "View in Guard" })).toHaveCount(0);
    await expect(desktop).toContainText("Choose a Cluster");
    await expect(desktop).not.toContainText(/unexpected-label|Protected|managed session/);
    await expect(page.getByLabel("Managed agent").locator("option")).toHaveCount(2);
    await expect(page.getByLabel("Managed agent")).not.toContainText(/Muse|Grok Bot/);
    await openTab("Your Clusters");
    await page.getByRole("button", { name: "Labs", exact: true }).click();
    await openTab("Agents");
    await expect(desktop).toContainText("Nothing is sent to these apps");
    await desktop.getByRole("button", { name: "View in Guard" }).press("Enter");
    const context = page.getByRole("navigation", { name: "Cluster sections" }).getByRole("button", { name: "Context" });
    await expect(context).toBeFocused();
    await expect(context).toHaveAttribute("aria-current", "page");
    await expect(page).toHaveURL(/\/clusters\/alpha/);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    await page.goBack();
  }
  expect(disclosures).toEqual([]);
  expect(calls).toEqual([]);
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
