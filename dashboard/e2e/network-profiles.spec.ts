import { expect, test, type Page } from "@playwright/test";
import { openNetwork, selection, confirmation, intent_id, runtimeId, uaid } from "./network-enrollment-fixtures";
import { freeStateSnapshot } from "./fixture-states";

const scope = "a".repeat(64);
const account = { account_suffix: "11223344", workspace_suffix: "55667788" };
const profile = { id: "c0818314-058f-42bc-a327-dc2341debffe", name: "River", isDefault: true, thisDevice: true };

test("similar work profiles stay distinct without publishing their identifiers", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  const { openTab, calls } = await openNetwork(page);
  const second = { ...profile, name: "Ｒiver", id: "27b0c14e-b7bc-44a4-8071-0f43e373aad9", isDefault: false };
  const third = { ...second, name: "river", id: "27b0c14e-cccc-44a4-8071-0f43e373aad9" };
  const fourth = { ...second, name: "River · c0818314", id: "513488b2-ab29-486d-ab5d-62fecc133e35" };
  await page.route("**/broker/pair", async route => {
    expect(route.request().postDataJSON()).toEqual({ profile_version: 1, action: "list" });
    await route.fulfill({ json: { account, scope, profiles: [profile, second, third, fourth] } });
  });
  const panel = page.getByRole("region", { name: "Device profiles" });
  await panel.getByRole("button", { name: "Set up or manage profiles" }).click();
  await expect(panel.getByRole("button", { name: "Devices for River · c0818314", exact: true })).toBeVisible();
  await expect(panel.getByRole("button", { name: "Rename River · c0818314 · 513488b2", exact: true })).toBeVisible();
  await expect(panel.getByRole("button", { name: "Rename Ｒiver · " + second.id })).toBeVisible();
  await expect(panel.getByRole("button", { name: "Rename river · " + third.id })).toBeVisible();
  await openTab("Agents");
  await page.getByRole("button", { name: "Use my work name" }).click();
  const selector = page.getByRole("combobox", { name: "Work profile", exact: true });
  await selector.selectOption({ label: "Ｒiver · " + second.id });
  await expect(page.getByLabel("Agent name", { exact: true })).toHaveValue(second.name);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
  expect(calls).toEqual([]);
});

test("leaving during a work name lookup keeps the typed draft and ignores late results", async ({ page }) => {
  const { openTab, calls } = await openNetwork(page);
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Register an agent with Broker" });
  const name = panel.getByLabel("Agent name", { exact: true });
  await name.fill("Draft");
  await page.route("**/broker/pair", async route => {
    await page.evaluate(() => window.dispatchEvent(new Event("blur")));
    await route.fulfill({ json: { account, scope, profiles: [profile] } });
  });
  const response = page.waitForResponse("**/broker/pair");
  await panel.getByRole("button", { name: "Use my work name" }).click();
  await (await response).finished();
  await expect(panel.getByRole("button", { name: "Use my work name" })).toBeEnabled();
  await expect(name).toHaveValue("Draft");
  expect(calls).toEqual([]);
});

for (const away of [true, false]) test(`work names resume after consent only in the active window (away=${away})`, async ({ page }) => {
  const { openTab, calls } = await openNetwork(page);
  await mockConsent(page);
  let lookups = 0;
  await page.route("**/broker/pair", route => {
    expect(route.request().postDataJSON()).toEqual({ action: "list", profile_version: 1 });
    if (++lookups === 1) return route.fulfill({ status: 401, json: { error: "network_consent_required" } });
    return route.fulfill({ json: { account, scope, profiles: [profile] } });
  });
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Register an agent with Broker" });
  await panel.getByLabel("Agent name", { exact: true }).fill("Draft");
  await panel.getByRole("button", { name: "Use my work name" }).click();
  await expect(panel.getByLabel("Agent name", { exact: true })).toHaveValue("");
  await expect(panel.getByRole("button", { name: "Keep my typed name" })).toBeVisible();
  if (away) await page.evaluate(() => window.dispatchEvent(new Event("blur")));
  await panel.getByRole("button", { name: "Continue with Guard Cloud" }).click();
  if (away) {
    await expect(panel.getByText(/Connected. Choose Use my work name/)).toBeVisible();
    expect(lookups).toBe(1);
    await expect(panel.getByLabel("Agent name", { exact: true })).toHaveValue("Draft");
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await panel.getByRole("button", { name: "Use my work name" }).click();
  }
  await expect(panel.getByLabel("Agent name", { exact: true })).toHaveValue("River");
  expect(lookups).toBe(2);
  expect(calls).toEqual([]);
});

for (const change of ["renamed", "unlinked", "replaced", "unavailable", "workspace changed"]) {
  test(`rechecks a ${change} work profile before publishing or saving a receipt`, async ({ page }) => {
    const { openTab, calls } = await openNetwork(page);
    let confirming = false;
    await page.route("**/broker/pair", route => {
      expect(route.request().postDataJSON()).toEqual({ action: "list", profile_version: 1 });
      if (confirming && change === "unavailable") return route.fulfill({ status: 503, json: {} });
      const current = { ...profile };
      if (confirming && change === "renamed") current.name = "Studio";
      if (confirming && change === "unlinked") current.thisDevice = false;
      if (confirming && change === "replaced") current.id = "27b0c14e-b7bc-44a4-8071-0f43e373aad9";
      return route.fulfill({ json: { account, profiles: [current],
        scope: confirming && change === "workspace changed" ? "b".repeat(64) : scope } });
    });
    await page.route("**/broker/quote", route => route.fulfill({ json: {
      intent_id, quote_id: confirmation.quote_id, billing: account, profile_scope: scope,
      expires_at: new Date(Date.now() + 60000).toISOString(), registration_fee_credits: 7,
    } }));
    await openTab("Agents");
    const panel = page.getByRole("region", { name: "Register an agent with Broker" });
    await panel.getByLabel("Managed agent").selectOption(selection.agent_ref);
    await panel.getByLabel("Network for registration").selectOption(selection.network_id);
    await panel.getByRole("button", { name: "Use my work name" }).click();
    await expect(panel.getByLabel("Agent name", { exact: true })).toHaveValue("River");
    await panel.getByRole("button", { name: "Get registration quote" }).click();
    await expect(panel.getByText(/publish “River”/)).toBeVisible();
    confirming = true;
    await panel.getByRole("button", { name: "Register for 7 credits" }).click();
    await expect(panel.getByRole("alert")).toContainText("Choose your work name again");
    await expect(panel.getByLabel("Agent name", { exact: true })).toHaveValue("");
    expect(calls).toEqual([]);
    expect(await page.evaluate(() => JSON.stringify(sessionStorage))).not.toContain(intent_id);
  });
}

test("work names stay private until a matching registration preview is confirmed", async ({ page }) => {
  const { openTab, calls } = await openNetwork(page);
  let profileScope = "b".repeat(64);
  await page.route("**/broker/pair", route => {
    expect(route.request().postDataJSON()).toEqual({ action: "list", profile_version: 1 });
    return route.fulfill({ json: { account, scope, profiles: [profile,
      { ...profile, name: "Design", isDefault: false, id: "27b0c14e-b7bc-44a4-8071-0f43e373aad9" },
      { ...profile, name: "Remote", isDefault: false, thisDevice: false, id: "11223344-5566-4777-8888-999900001111" }] } });
  });
  await page.route("**/broker/quote", route => {
    expect(route.request().postDataJSON()).toEqual(selection);
    return route.fulfill({ json: { intent_id, quote_id: confirmation.quote_id,
      billing: account, profile_scope: profileScope, expires_at: new Date(Date.now() + 60000).toISOString(),
      registration_fee_credits: 7 } });
  });
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Register an agent with Broker" });
  await panel.getByLabel("Managed agent").selectOption(selection.agent_ref);
  await panel.getByLabel("Network for registration").selectOption(selection.network_id);
  const name = panel.getByLabel("Agent name", { exact: true });
  const choose = panel.getByRole("button", { name: "Use my work name" });
  await choose.click();
  await expect(name).toHaveValue("River");
  const profiles = panel.getByRole("combobox", { name: "Work profile", exact: true });
  await expect(profiles.getByRole("option")).toHaveCount(2);
  await profiles.selectOption({ label: "Design" });
  await expect(name).toHaveValue("Design");
  const quote = panel.getByRole("button", { name: "Get registration quote" });
  await quote.click();
  await expect(name).toHaveValue("");
  await expect(panel.getByText(/Check your Cloud workspace/)).toBeVisible();
  profileScope = scope;
  await name.fill("Draft");
  await choose.click();
  await quote.click();
  await expect(panel.getByText(/publish “River”/)).toBeVisible();
  await page.evaluate(() => window.dispatchEvent(new Event("blur")));
  await expect(name).toHaveValue("Draft");
  await expect(panel.getByText(/publish “River”/)).toHaveCount(0);
  expect(calls).toEqual([]);
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await choose.click();
  await expect(name).toHaveValue("River");
  await quote.click();
  await page.route("**/broker/register", route => route.fulfill({ json: {
    runtime_id: runtimeId, registration: "registered", uaid, awaiting_credits: false,
  } }));
  await panel.getByRole("button", { name: "Register for 7 credits" }).click();
  await page.route("**/broker/intent", route => route.fulfill({ json: {
    runtime_id: runtimeId, confirmed: true, expired: false,
  } }));
  await page.route("**/broker/pair", route => route.fulfill({ json: {
    runtime_id: runtimeId, state: "paired", relay_uaid: uaid,
  } }));
  await panel.getByRole("button", { name: "Connect agent" }).click();
  await panel.getByRole("button", { name: "Register another agent" }).click();
  await expect(name).toHaveValue("");
});

test("a second computer compares a code before the first one allows private profile access", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  await openNetwork(page, "manual");
  const requestId = "aabbccdd-1234-4555-a666-778899001122";
  const expiresAt = new Date(Date.now() + 240000).toISOString();
  const device = "12345678-1010-4444-8888-aabbccddeeff";
  let first = false, approved = false, removed = false;
  await page.route("**/broker/pair", route => {
    const input = route.request().postDataJSON();
    const reply = (body: object) => route.fulfill({ json: { scope, account, ...body } });
    if (input.action === "list") return reply({ profiles: [{ ...profile, thisDevice: first || approved }] });
    expect(input.scope).toBe(scope);
    expect(input.profile_id).toBe(profile.id);
    if (input.action === "request_device") return reply({ requestId, expiresAt });
    if (input.action === "review_devices") return reply({
      devices: [{ id: profile.id, current: true }, ...(approved ? [{ id: device, current: false }] : [])],
      pending: approved || removed ? [] : [{ requestId, expiresAt }],
    });
    if (input.action === "approve_device") {
      expect(input.request_id).toBe(requestId);
      approved = true;
    } else {
      expect(input.action).toBe("remove_device");
      expect(input.device_id).toBe(device);
      removed = true;
      approved = false;
    }
    return reply({ updated: true });
  });
  const panel = page.getByRole("region", { name: "Device profiles" });
  const button = (name: string) => panel.getByRole("button", { name, exact: true });
  await button("Set up or manage profiles").click();
  await button("Use River here").press("Enter");
  await expect(panel.getByText("AABB CCDD 1234")).toBeVisible();
  await button("Close profiles").click();
  first = true;
  await button("Set up or manage profiles").click();
  await button("Devices for River").press("Enter");
  await expect(panel.getByText("AABB CCDD 1234")).toBeVisible();
  await expect(button("Allow device for River, AABB CCDD 1234")).toBeDisabled();
  await panel.getByLabel("The codes match").check();
  await button("Allow device for River, AABB CCDD 1234").press("Enter");
  await button("Unlink device for River, 1234 5678 1010").click();
  expect(removed).toBe(false);
  await button("Confirm unlink for River, 1234 5678 1010").click();
  await expect(panel.getByRole("button", { name: /^Unlink device/ })).toHaveCount(0);
  expect(removed).toBe(true);
});

test("an expired request cannot be approved and refresh clears the comparison", async ({ page }) => {
  await openNetwork(page, "manual");
  const current = { id: profile.id, current: true };
  const item = { requestId: "11223344-5566-4777-8888-999900001111", expiresAt: new Date(Date.now() + 180000).toISOString() };
  const writes: string[] = [];
  let expired = false;
  await page.route("**/broker/pair", route => {
    const { action } = route.request().postDataJSON();
    if (action === "list") return route.fulfill({ json: { account, scope, profiles: [profile] } });
    if (action !== "review_devices") writes.push(action);
    return route.fulfill({ json: { account, scope, devices: [current],
      pending: [expired ? { ...item, expiresAt: new Date(0).toISOString() } : item] } });
  });
  const panel = page.getByRole("region", { name: "Device profiles" });
  const button = (name: string) => panel.getByRole("button", { name, exact: true });
  await button("Set up or manage profiles").click();
  await button("Devices for River").click();
  await panel.getByLabel("The codes match").check();
  await expect(button("Allow device for River, 1122 3344 5566")).toBeEnabled();
  await button("Refresh devices").click();
  await expect(panel.getByLabel("The codes match")).not.toBeChecked();
  expired = true;
  await button("Refresh devices").click();
  await expect(panel.getByText("Expired", { exact: true })).toBeVisible();
  await expect(panel.getByRole("button", { name: /^Allow device/ })).toHaveCount(0);
  await expect(panel.getByRole("button", { name: /^Unlink device/ })).toHaveCount(0);
  expect(writes).toEqual([]);
});

test("first device and additional profiles require neither a run nor a registration", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  const { calls } = await openNetwork(page, "manual");
  await page.route("**/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: 0, local_networks: [], enrollment_auth: "cloud_dpop_v1",
  } }));
  await page.route("**/v1/swarm", route => route.abort());
  const actions: string[] = [];
  const profiles: typeof profile[] = [];
  await page.route("**/broker/pair", async route => {
    const input = route.request().postDataJSON();
    actions.push(input.action);
    expect(input.profile_version).toBe(1);
    if (input.action !== "list") expect(input.scope).toBe(scope);
    if (input.action === "setup") {
      expect(input).toEqual({ action: "setup", name: "River", profile_version: 1, scope });
      profiles.push({ ...profile });
      return route.abort();
    }
    if (input.action === "create") {
      expect(input.request_id).toMatch(/^[a-f0-9-]{36}$/);
      profiles.push({ ...profile, name: input.name, id: input.request_id, isDefault: false });
    }
    if (input.action === "default") {
      expect(input.profile_id).toBe(profiles[1].id);
      profiles.reverse();
      profiles.forEach((item, i) => { item.isDefault = i === 0; });
    }
    await route.fulfill({ json: { account, scope, profiles } });
  });
  await page.reload();
  const panel = page.getByRole("region", { name: "Device profiles" });
  await panel.getByRole("button", { name: "Set up or manage profiles" }).press("Enter");
  await expect(panel.getByLabel("Work name")).toBeFocused();
  await expect(panel.getByRole("button", { name: "Set up this device" })).toBeInViewport({ ratio: 1 });
  await panel.getByLabel("Work name").fill("River");
  await panel.getByRole("button", { name: "Set up this device" }).press("Enter");
  await expect(panel.getByRole("alert")).toBeVisible();
  await panel.getByRole("button", { name: "Refresh profiles" }).click();
  await expect(panel.getByText("River")).toBeVisible();
  const add = panel.getByRole("button", { name: "Add another profile" });
  await add.press("Enter");
  await panel.getByRole("button", { name: "Cancel" }).press("Enter");
  await expect(add).toBeFocused();
  await add.press("Enter");
  await panel.getByLabel("Work name").fill("River ");
  await expect(panel.getByRole("button", { name: "Save profile" })).toBeDisabled();
  await expect(panel.getByRole("alert")).toContainText("already have a profile");
  await panel.getByLabel("Work name").fill("Research");
  await panel.getByRole("button", { name: "Save profile" }).press("Enter");
  await expect(panel.getByRole("status").filter({ hasText: "Profile added" })).toBeFocused();
  await panel.getByRole("button", { name: "Make Research the default" }).press("Enter");
  await expect(panel.getByRole("status").filter({ hasText: "Default updated" })).toBeFocused();
  await expect(panel.getByRole("button", { name: "Make River the default" })).toBeVisible();
  expect(actions).toEqual(["list", "setup", "list", "create", "default"]);
  expect(calls).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
});

async function mockConsent(page: Page) {
  await page.route("**/v1/cloud/connect", async route => {
    if (route.request().method() !== "POST") {
      return route.fulfill({ json: { connect_required: false, connect_flow: null } });
    }
    expect(route.request().postDataJSON()).toEqual({ network_enrollment: true });
    await page.evaluate(() => {
      Object.defineProperty(document, "hidden", { configurable: true, value: true });
      document.dispatchEvent(new Event("visibilitychange"));
      Reflect.deleteProperty(document, "hidden");
      document.dispatchEvent(new Event("visibilitychange"));
    });
    return route.fulfill({ status: 202, json: { connect_required: true, connect_flow: {
      purpose: "network_enrollment", state: "running", browser_opened: true,
      connect_url: "https://hol.org/guard/connect", poll_after_ms: 250,
      authorize_url: "https://hol.org/api/guard/oauth/authorize?network_enrollment=on",
    } } });
  });
}

async function refreshRuntime(page: Page) {
  const response = page.waitForResponse(r => new URL(r.url()).pathname === "/v1/runtime");
  await page.clock.fastForward(12_100);
  await response;
}

for (const change of [false, true]) test(`a private invite survives first sign-in and device setup (switch workspace=${change})`, async ({ page }) => {
  await page.clock.install();
  await page.setViewportSize({ width: 375, height: 812 });
  const { calls } = await openNetwork(page, "manual");
  await mockConsent(page);
  const joins: unknown[] = [];
  const actions: unknown[] = [];
  await page.route("**/agent-network/status", route => route.fulfill({ json: {
    enabled: true, enrollment_auth: "cloud_dpop_v1", networks: joins.length,
    local_networks: joins.length ? [{ network_id: "team", display_name: "Team" }] : [],
  } }));
  await page.route("**/v1/swarm", route => route.fulfill({ json: { agents: [] } }));
  await page.route("**/broker/pair", route => {
    const input = route.request().postDataJSON();
    actions.push(input);
    if (actions.length === 1) return route.fulfill({ status: 401, json: { error: "network_consent_required" } });
    return route.fulfill({ json: { account, scope, profiles: input.action === "setup" ? [profile] : [] } });
  });
  await page.route("**/agent-network/join", route => {
    joins.push(route.request().postDataJSON());
    return route.fulfill({ json: { state: "joined", network_id: "team" } });
  });
  await page.reload();
  await page.getByText("Browse Networks", { exact: true }).click();
  const button = (name: string) => page.getByRole("button", { name, exact: true });
  await button("Join a Network").press("Enter");
  await button("I already have an invite").press("Enter");
  await page.getByText("Paste text instead").click();
  const invite = {
    network_id: "team", display_name: "Team", invite_id: "fixture", owner_public_key: "fixture",
    expires_at: "2099-01-01T00:00:00Z", owner_fingerprint_sha256: "a".repeat(64),
    signature: "test", mls_welcome: "private-welcome", mls_ratchet_tree: "tree", mls_material_signature: "test",
  };
  const input = page.getByRole("textbox", { name: "Invite from the owner" });
  await input.fill(JSON.stringify(invite));
  const check = page.getByLabel("The full owner fingerprint matches.");
  await check.check();
  expect(actions).toEqual([]);
  await button("Set up or manage profiles").press("Enter");
  await button("Continue with Guard Cloud").press("Enter");
  const workName = page.getByLabel("Work name");
  await expect(workName).toBeVisible();
  let workspace = "first";
  await page.route("**/v1/runtime**", route => route.fulfill({ json: {
    ...freeStateSnapshot, cloud_state: "paired_active", cloud_workspace_id: workspace,
    cloud_user_profile: { display_name: "River", email: "same", avatar_url: "" },
  } }));
  await refreshRuntime(page);
  await expect(workName).toHaveValue("River");
  const preview = page.getByRole("group", { name: "Profile preview" });
  await expect(preview.getByText("River", { exact: true })).toBeVisible();
  await expect(workName).toHaveAccessibleDescription(/Nothing is published/);
  await workName.fill("  " + "海".repeat(80) + "  ");
  await expect(preview.getByText("海".repeat(80), { exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
  await expect(input).toHaveValue(JSON.stringify(invite));
  if (change) {
    workspace = "second";
    await refreshRuntime(page);
    await expect(button("I already have an invite")).toBeVisible();
    await expect(input).toHaveCount(0);
    await expect(workName).toHaveCount(0);
    await expect(preview).toHaveCount(0);
    expect(joins).toEqual([]);
    expect(calls).toEqual([]);
    return;
  }
  const long = "R".repeat(81);
  await workName.fill(long);
  await expect(workName).toHaveValue(long);
  await expect(workName).toHaveAccessibleDescription(/80/);
  await expect(button("Set up this device")).toBeDisabled();
  await workName.fill("Ri\u202ever");
  await expect(workName).toHaveAccessibleDescription(/formatting/);
  await expect(preview).not.toContainText("\u202e");
  await workName.press("Enter");
  await expect(button("Set up this device")).toBeDisabled();
  await workName.fill("River");
  await button("Set up this device").press("Enter");
  await expect(page.getByRole("status").filter({ hasText: "Device connected" })).toBeFocused();
  await expect(page.getByRole("region", { name: "Device profiles" }).getByText("River", { exact: true })).toBeVisible();
  await expect(input).toHaveValue(JSON.stringify(invite));
  await expect(check).not.toBeChecked();
  await expect(button("Join verified Network")).toBeDisabled();
  expect(joins).toEqual([]);
  const list = { action: "list", profile_version: 1 };
  expect(actions).toEqual([list, list, { action: "setup", profile_version: 1, scope, name: "River" }]);
  expect(await page.evaluate(() => JSON.stringify([location.href, history.state, localStorage, sessionStorage]))).not.toContain("private-welcome");
  await check.press("Space");
  await button("Join verified Network").press("Enter");
  await expect.poll(() => joins).toEqual([{ ...invite, confirmed_owner_fingerprint_sha256: invite.owner_fingerprint_sha256 }]);
  expect(calls).toEqual([]);
});

test("leaving for Cloud consent resumes the preview without creating a profile", async ({ page }) => {
  await openNetwork(page, "manual");
  const actions: string[] = [];
  await page.route("**/broker/pair", route => {
    actions.push(route.request().postDataJSON().action);
    if (actions.length === 1) return route.fulfill({ status: 401, json: { error: "network_consent_required" } });
    return route.fulfill({ json: { account, scope, profiles: [] } });
  });
  await mockConsent(page);
  const panel = page.getByRole("region", { name: "Device profiles" });
  await panel.getByRole("button", { name: "Set up or manage profiles" }).click();
  await panel.getByRole("button", { name: "Continue with Guard Cloud" }).click();
  await expect(panel.getByLabel("Work name")).toBeVisible();
  expect(actions).toEqual(["list", "list"]);
});

for (const retry of ["Refresh profiles", "Continue with Guard Cloud"])
for (const changed of [false, true]) test(`${retry} rechecks a pending profile before resubmission (changed=${changed})`, async ({ page }) => {
  await openNetwork(page, "manual");
  await mockConsent(page);
  const writes: unknown[] = [];
  await page.route("**/broker/pair", route => {
    const input = route.request().postDataJSON();
    if (input.action === "create") {
      writes.push(input);
      if (writes.length === 1 && retry === "Refresh profiles") {
        return route.fulfill({ status: 503, json: { error: "network_authorization_unavailable" } });
      }
      if (writes.length === 1) return route.fulfill({ status: 401, json: { error: "network_consent_required" } });
    }
    return route.fulfill({ json: { account, scope: writes.length && changed ? "b".repeat(64) : scope,
      profiles: [profile, { ...profile, name: "Studio", isDefault: false, id: "2d3c00a1-0f17-4c53-b014-7c736a2ec84c" }] } });
  });
  const panel = page.getByRole("region", { name: "Device profiles" });
  await panel.getByRole("button", { name: "Set up or manage profiles" }).click();
  const add = panel.getByRole("button", { name: "Add another profile" });
  await add.click();
  await expect(panel.getByRole("button", { name: "Make Studio the default" })).toBeDisabled();
  const field = panel.getByLabel("Work name");
  await field.fill("Planning");
  await field.press("Enter");
  await panel.getByRole("button", { name: retry }).click();
  await expect(panel.getByText("River")).toBeVisible();
  expect(writes).toHaveLength(1);
  if (changed) {
    await add.click();
    await expect(field).toHaveValue("");
  } else {
    await expect(field).toHaveValue("Planning");
    await field.press("Enter");
    await expect(add).toBeVisible();
    expect(writes).toEqual([writes[0], writes[0]]);
  }
});

test("refreshing unavailable sign-in details reads profiles without restarting consent", async ({ page }) => {
  await openNetwork(page, "manual");
  let reads = 0;
  await page.route("**/broker/pair", route => {
    expect(route.request().postDataJSON()).toEqual({ action: "list", profile_version: 1 });
    if (++reads === 1) return route.fulfill({ status: 503, json: { error: "network_authorization_unavailable" } });
    return route.fulfill({ json: { account, scope, profiles: [profile] } });
  });
  const panel = page.getByRole("region", { name: "Device profiles" });
  await panel.getByRole("button", { name: "Set up or manage profiles" }).click();
  await expect(panel.getByRole("alert")).toContainText("unlock your device");
  await expect(panel.getByRole("button", { name: "Continue with Guard Cloud" })).toHaveCount(0);
  await panel.getByRole("button", { name: "Refresh profiles" }).press("Enter");
  await expect(panel.getByRole("button", { name: "Rename River" })).toBeVisible();
  expect(reads).toBe(2);
});

test("switching workspace clears private and public drafts under the same account", async ({ page }) => {
  await page.clock.install();
  const { openTab } = await openNetwork(page);
  let workspace = "first";
  let email = "same";
  await page.route("**/v1/runtime**", route => route.fulfill({ json: {
    ...freeStateSnapshot, cloud_state: "paired_active", cloud_workspace_id: workspace,
    cloud_user_profile: email ? { display_name: "River", email, avatar_url: "" } : null,
  } }));
  const refresh = () => refreshRuntime(page);
  await refresh();
  await page.route("**/broker/pair", route => route.fulfill({ json: { account, scope, profiles: [] } }));
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Register an agent with Broker" });
  await panel.getByLabel("Managed agent").selectOption(selection.agent_ref);
  await panel.getByLabel("Network for registration").selectOption(selection.network_id);
  const alias = panel.getByLabel("Agent name", { exact: true });
  await alias.fill("Private design");
  await page.getByRole("button", { name: "Set up or manage profiles" }).click();
  const draft = page.getByLabel("Work name", { exact: true });
  await draft.fill("Design");
  await refresh();
  await expect(draft).toHaveValue("Design");
  await expect(alias).toHaveValue("Private design");
  workspace = "second";
  email = "";
  await refresh();
  await expect(draft).toHaveCount(0);
  await expect(alias).not.toHaveValue("Private design");
  await alias.fill("Between snapshots");
  email = "different";
  await refresh();
  await expect(alias).not.toHaveValue("Between snapshots");
});

test("late sign-in suggests a name only until edited and changing accounts clears the draft", async ({ page }) => {
  await page.clock.install();
  await openNetwork(page, "manual");
  let display = "";
  let accountKey = "first";
  let offline = false;
  let storage = "healthy";
  await page.route("**/v1/runtime**", route => route.fulfill({ json: {
    ...freeStateSnapshot, cloud_state: storage === "healthy" ? "paired_active" : "local_only",
    oauth_storage_health: { configured: storage !== "not_configured", state: storage },
    cloud_user_profile: display ? { display_name: display, email: accountKey, avatar_url: "" } : null,
  } }));
  await page.route("**/broker/pair", route => route.fulfill({ json: { account, scope, profiles: [] } }));
  const panel = page.getByRole("region", { name: "Device profiles" });
  await panel.getByRole("button", { name: "Set up or manage profiles" }).click();
  const name = panel.getByLabel("Work name");
  await expect(name).toHaveValue("");
  const refresh = () => refreshRuntime(page);
  display = "River";
  await refresh();
  await expect(name).toHaveValue("River");
  await name.fill("My work name");
  await page.route("**/v1/runtime**", route => offline ? route.fulfill({ status: 503, json: {} }) : route.fallback());
  offline = true;
  await refresh();
  offline = false;
  display = "";
  await refresh();
  await expect(name).toHaveValue("My work name");
  storage = "degraded";
  await refresh();
  await expect(name).toHaveValue("My work name");
  storage = "healthy";
  display = "New suggestion";
  await refresh();
  await expect(name).toHaveValue("My work name");
  accountKey = "second";
  await refresh();
  await expect(name).toHaveCount(0);
  await panel.getByRole("button", { name: "Set up or manage profiles" }).click();
  await name.fill("Second account");
  display = "";
  storage = "not_configured";
  await refresh();
  await expect(name).toHaveCount(0);
});

test("editing a name keeps the profile and checks the original name", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  await openNetwork(page, "manual");
  const edits: unknown[] = [];
  await page.route("**/broker/pair", route => {
    const input = route.request().postDataJSON();
    if (input.action !== "list") edits.push(input);
    return route.fulfill({ json: { account, scope, profiles: [
      { ...profile, name: input.name ?? profile.name },
      { ...profile, id: "2d3c00a1-0f17-4c53-b014-7c736a2ec84c", name: "Studio", isDefault: false },
    ] } });
  });
  const panel = page.getByRole("region", { name: "Device profiles" });
  await panel.getByRole("button", { name: "Set up or manage profiles" }).click();
  const rename = panel.getByRole("button", { name: "Rename River" });
  await rename.click();
  const field = panel.getByLabel("Work name");
  await expect(field).toHaveValue("River");
  const save = panel.getByRole("button", { name: "Save name" });
  await expect(save).toBeDisabled();
  await field.fill("Studio");
  await expect(save).toBeDisabled();
  await panel.getByRole("button", { name: "Cancel" }).click();
  await expect(rename).toBeFocused();
  await rename.click();
  await field.fill("Research");
  await field.press("Enter");
  await expect(panel.getByRole("button", { name: "Rename Research" })).toBeFocused();
  expect(edits).toEqual([{ action: "rename", profile_version: 1, scope,
    profile_id: profile.id, expected_name: "River", name: "Research" }]);
});

test("a profile on a different device cannot be silently adopted", async ({ page }) => {
  await openNetwork(page, "manual");
  await page.route("**/broker/pair", route => route.fulfill({ json: {
    account, scope, profiles: [{ ...profile, thisDevice: false }],
  } }));
  await page.getByRole("button", { name: "Set up or manage profiles" }).click();
  const panel = page.getByRole("region", { name: "Device profiles" });
  await expect(panel.getByText("On another device")).toBeVisible();
  await expect(panel.getByLabel("Work name")).toHaveCount(0);
  await expect(panel.getByRole("button", { name: /Add another|Make .* default|Rename/ })).toHaveCount(0);
});
