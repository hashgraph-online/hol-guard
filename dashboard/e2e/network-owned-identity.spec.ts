import { expect, test } from "@playwright/test";
import { makeAgent } from "./swarm-fixture";
import { openNetwork, openSection, intent_id, selection, runtimeId, uaid, storageKey } from "./network-enrollment-fixtures";

for (const devicePicker of [true, false]) test(`Swarm opens the agent picker without registering (device picker: ${devicePicker})`, async ({ page }) => {
  const { calls } = await openNetwork(page);
  if (devicePicker) await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, enrollment_auth: "cloud_dpop_v1", networks: 1,
    local_networks: [{ network_id: "alpha", display_name: "Labs", can_invite: true,
      device_enrollment_ref: "device:" + "a".repeat(64) }],
  } }));
  await page.goto("/swarm?guardDaemon=http://127.0.0.1:4175");
  await page.getByRole("button", { name: "Add an agent" }).click();
  if (devicePicker) {
    await expect(page).toHaveURL(/\/clusters\/alpha(?:[?#]|$)/);
    await expect(page.getByRole("heading", { name: "Choose your agents" })).toBeFocused();
    await expect(page.getByRole("button", { name: "Register or link a cloud identity" })).toBeVisible();
  } else {
    await expect(page.getByRole("heading", { name: "Add an agent to a Cluster" })).toBeFocused();
    await expect(page.getByLabel("Managed agent")).toHaveValue(selection.agent_ref);
    await expect(page.getByLabel("Cluster for registration")).toHaveValue("alpha");
  }
  expect(calls).toEqual([]);
});

test("messaging finish sends both approvals for the compared pair", async ({ page }) => {
  const { calls } = await openNetwork(page);
  const local = "synthetic-local-card", peer = "synthetic-peer-card";
  const comparison = "c".repeat(64), localReceipt = "A".repeat(86), peerReceipt = "B".repeat(86);
  const setupCalls: unknown[] = [];
  let connected = false;
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, enrollment_auth: "cloud_dpop_v1", networks: 1,
    local_networks: [{ network_id: "alpha", display_name: "Labs", can_invite: true, mls_epoch: 1,
      messaging_setup: true, context_recipients: connected ? [{ key_id: "peer", uaid: "uaid:aid:fixture" }] : [] }],
  } }));
  await page.route("**/v1/agent-network/setup-messaging", route => {
    const body = route.request().postDataJSON();
    setupCalls.push(body);
    if (body.action === "start") return route.fulfill({ json: { card: local } });
    if (body.action === "review") return route.fulfill({ json: { comparison } });
    if (body.action === "confirm") return route.fulfill({ json: { receipt: localReceipt } });
    expect(body).toEqual({ action: "finish", network_id: "alpha", local, peer, comparison,
      local_receipt: localReceipt, receipt: peerReceipt });
    connected = true;
    return route.fulfill({ json: { connected: true, peer: "peer" } });
  });
  await page.goto("/clusters/alpha?guardDaemon=http://127.0.0.1:4175");
  await page.getByRole("button", { name: "Connect devices" }).click();
  const contact = page.getByRole("group", { name: "Other device’s contact card", exact: true });
  await contact.getByText("Paste text instead", { exact: true }).click();
  const contactText = contact.getByRole("textbox", { name: "Other device’s contact card" });
  await expect(contactText).toBeVisible();
  await contactText.fill(peer);
  await page.getByRole("button", { name: "Check cards" }).click();
  await expect(page.getByRole("button", { name: "Connect this device" })).toHaveCount(0);
  await page.getByRole("button", { name: "Codes match · Approve" }).click();
  const finish = page.getByRole("button", { name: "Connect this device" });
  const approval = page.getByRole("group", { name: "Other device’s approval", exact: true });
  await approval.getByText("Paste text instead", { exact: true }).click();
  const other = approval.getByRole("textbox", { name: "Other device’s approval" });
  await expect(other).toBeVisible();
  await other.fill(localReceipt);
  await expect(finish).toBeDisabled();
  await other.fill(peerReceipt);
  await finish.click();
  await expect(page.getByText(/This device is ready/)).toBeVisible();
  expect(setupCalls).toEqual([
    { action: "start", network_id: "alpha" },
    { action: "review", network_id: "alpha", local, peer },
    { action: "confirm", network_id: "alpha", local, peer, comparison },
    { action: "finish", network_id: "alpha", local, peer, comparison, local_receipt: localReceipt, receipt: peerReceipt },
  ]);
  expect(calls).toEqual([]);
});

for (const identified of [true, false]) test(`the local task composer respects the launch identity (identified=${identified})`, async ({ page }) => {
  const { calls } = await openNetwork(page);
  const agent = makeAgent({ agent_ref: selection.agent_ref });
  let started = false;
  await page.route("**/v1/swarm", route => route.fulfill({ json: {
    schema: "guard-swarm-snapshot.v1", epoch: "one", observed_at_ms: 1,
    adapters: [{ id: "codex", label: "Codex", installed: true, launch_supported: true, detail: "" }],
    discovery: { state: "ready", limited: false, detail: "" }, agents: started ? [agent] : [],
  } }));
  await page.route("**/v1/swarm/launch", route => {
    started = true;
    return route.fulfill({ json: { agent: identified ? { ...agent, state: "starting", agent_ref: undefined } : makeAgent({ id: "starting" }) } });
  });
  await page.goto("/clusters/alpha?guardDaemon=http://127.0.0.1:4175");
  await page.getByRole("button", { name: "Add an agent" }).click();
  const start = page.getByRole("button", { name: "Start a local task" });
  await start.click();
  const dialog = page.getByRole("dialog", { name: "Start a new agent" });
  await dialog.getByRole("button", { name: "Cancel" }).click();
  expect(started).toBe(false);
  await start.click();
  await dialog.getByLabel("Project directory").fill("/Projects/guard-dashboard");
  await dialog.getByRole("textbox", { name: "Goal", exact: true }).fill("Review the dashboard");
  await dialog.getByRole("button", { name: "Start agent", exact: true }).click();
  await expect(page.getByLabel("Managed agent")).toHaveValue(identified ? selection.agent_ref : "");
  if (!identified) {
    await expect(page.getByText(/The task started but isn’t ready/)).toBeVisible();
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(page.getByLabel("Managed agent")).toHaveValue("");
    await expect(page.getByRole("button", { name: "Get registration quote" })).toBeDisabled();
  }
  await expect(page.getByLabel("Cluster for registration")).toBeDisabled();
  expect(calls).toEqual([]);
});

test("a missing local task bundle keeps manual pairing editable", async ({ page }) => {
  await openNetwork(page);
  await page.route("**/assets/chunks/swarm-workspace-*.js", route => route.abort());
  await page.route("**/v1/swarm", route => route.fulfill({ json: {
    schema: "guard-swarm-snapshot.v1", epoch: "one", observed_at_ms: 1,
    adapters: [{ id: "codex", label: "Codex", installed: true, launch_supported: true, detail: "" }],
    discovery: { state: "ready", limited: false, detail: "" }, agents: [],
  } }));
  const cluster = new URL(page.url());
  cluster.pathname = "/clusters/alpha";
  await page.goto(cluster.href);
  await page.getByRole("button", { name: "Add an agent" }).click();
  await page.getByRole("button", { name: "Pair manually" }).click();
  const draft = page.getByLabel("Agent id", { exact: true });
  await draft.fill("pending");
  await page.getByRole("button", { name: "Start a local task" }).click();
  await expect(page.getByText(/Finish your edits before reloading Guard/)).toBeVisible();
  await expect(draft).toHaveValue("pending");
  await draft.fill("");
  await page.getByRole("button", { name: "Reload Guard", exact: true }).click();
  await expect(page.getByRole("button", { name: "Add an agent" })).toBeVisible();
});

test("creating a Cluster leads straight to one scoped choice without registering an agent", async ({ page }) => {
  const { calls } = await openNetwork(page);
  const created = { network_id: "private-id", display_name: "Design", can_invite: true, mls_epoch: 1 };
  await page.route("**/v1/agent-network/networks", async route => {
    await page.route("**/v1/agent-network/status", request => request.fulfill({ json: {
      enabled: true, enrollment_auth: "cloud_dpop_v1", networks: 1, local_networks: [created],
    } }));
    await route.fulfill({ json: created });
  });
  await page.getByRole("button", { name: "Create a Cluster", exact: true }).click();
  await page.getByLabel("Cluster name").fill("Design");
  await page.getByRole("button", { name: "Create Cluster", exact: true }).press("Enter");
  await expect(page.getByRole("button", { name: "Overview · Design" })).toBeFocused();
  await expect(page.getByRole("heading", { name: "No agents yet" })).toBeVisible();
  const empty = page.getByRole("region", { name: "No agents yet" });
  // toBeVisible passes for screen-reader-only text, so check the guidance takes up real space.
  expect((await empty.boundingBox())?.height).toBeGreaterThan(80);
  await expect(empty).toContainText("Work with an agent on this device");
  await expect(empty).toContainText("Bring in a teammate or another computer");
  const add = page.getByRole("button", { name: "Add an agent", exact: true });
  for (const width of [320, 375, 1280]) {
    await page.setViewportSize({ width, height: width < 640 ? 667 : 812 });
    for (const action of [add, page.getByRole("button", { name: "Invite someone", exact: true })]) {
      await expect(action).toBeInViewport({ ratio: 1 });
      // Intersection alone misses the fixed bottom navigation.
      await expect.poll(() => action.evaluate(button => {
        const { left, right, bottom } = button.getBoundingClientRect();
        return button.contains(document.elementFromPoint((left + right) / 2, bottom - 2));
      })).toBe(true);
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
  }
  expect(await page.locator("body").innerText()).not.toMatch(/private-id|epoch|relay|membership record|public key/i);
  await add.press("Enter");
  await expect(page.getByRole("heading", { name: "Add an agent to a Cluster" })).toBeFocused();
  expect(calls).toEqual([]);
});

test("Context explains how to connect a recipient without confusing local apps with members", async ({ page }) => {
  const { calls } = await openNetwork(page);
  await page.setViewportSize({ width: 375, height: 812 });
  await page.route("**/v1/agent-network/context/proposals", route => route.fulfill({ json: { items: [] } }));
  await page.goto("/clusters/alpha?guardDaemon=http://127.0.0.1:4175");
  await page.getByRole("navigation", { name: "Cluster sections" }).getByRole("button", { name: "Context" }).click();
  await expect(page.getByText("Connect another device to send notes")).toBeVisible();
  await page.getByRole("button", { name: "Review a request" }).press("Enter");
  await expect(page.getByRole("heading", { name: "Invite a member" })).toBeFocused();
  const refresh = async (connected: boolean) => {
    await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
      enabled: true, enrollment_auth: "cloud_dpop_v1", networks: 1,
      local_networks: [{ network_id: "alpha", display_name: "Labs", can_invite: false,
        context_recipients: connected ? [{ key_id: "peer", uaid: "uaid:aid:design" }] : [] }],
    } }));
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  };
  await refresh(false);
  await openSection(page, "Context");
  await expect(page.getByText(/Ask the owner to check/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Invite someone" })).toHaveCount(0);
  const recipient = page.getByRole("combobox", { name: "Recipient" });
  await expect(recipient).toHaveCount(0);
  await refresh(true);
  await expect(recipient).toBeVisible();
  await expect(recipient).toHaveValue("");
  await expect(page.getByText(/Ask the owner to check/)).toHaveCount(0);
  expect(calls).toEqual([]);
});

for (const denied of [false, true]) test(`an owner can share steps from the roster (clipboard denied=${denied})`, async ({ page }) => {
  const { calls } = await openNetwork(page);
  await page.addInitScript(blocked => Object.defineProperty(navigator, "clipboard", {
    value: { writeText: async (text: string) => {
      if (blocked) throw new DOMException("Denied", "NotAllowedError");
      document.body.dataset.copied = text;
    } },
  }), denied);
  await page.setViewportSize({ width: 320, height: 680 });
  await page.goto("/clusters/alpha?guardDaemon=http://127.0.0.1:4175");
  await expect(page.getByRole("region", { name: "Cluster overview" })).toBeVisible();
  await expect(page.locator("#network-peer-request")).toBeHidden();
  await expect(page.locator("body")).not.toContainText(/local membership record|Local key epoch/);
  await page.getByRole("button", { name: "Review a request" }).click();
  await expect(page.getByRole("heading", { name: "Invite a member" })).toBeFocused();
  await expect(page.locator("body")).not.toHaveAttribute("data-copied");
  await openSection(page, "Overview");
  await page.getByRole("button", { name: "Invite someone", exact: true }).click();
  const steps = await page.locator("#network-invite-steps").inputValue();
  expect(steps.split("\n").filter(line => line.includes("://"))).toEqual([
    "New to HOL Guard? Install it first: https://hol.org/guard/install", "hol-guard-desktop://networks/join",
  ]);
  expect(steps).toContain("Browse Clusters → Join a Cluster → Create join request");
  expect(steps.replace("Try alpha updates", "")).not.toMatch(/Labs|alpha|uaid|key_package/i);
  if (denied) await expect(page.getByLabel("Steps to share")).toHaveValue(steps);
  else await expect(page.locator("body")).toHaveAttribute("data-copied", steps);
  await openSection(page, "Access");
  await page.getByText("Security and devices", { exact: true }).click();
  const toggle = page.getByText("Open the join screen on another device", { exact: true });
  await toggle.scrollIntoViewIfNeeded();
  await toggle.press("Enter");
  const code = page.getByLabel("Open the Guard Desktop join screen").locator("..");
  await expect.poll(() => code.evaluate(box => {
    const { top, bottom, left, width } = box.getBoundingClientRect();
    return [top + 2, bottom - 2].every(y => box.contains(document.elementFromPoint(left + width / 2, y)));
  })).toBe(true);
  await expect(toggle).toBeFocused();
  await openSection(page, "Overview");
  await page.getByRole("button", { name: "Review a request" }).click();
  await expect(page.getByRole("heading", { name: "Invite a member" })).toBeFocused();
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, enrollment_auth: "cloud_dpop_v1", networks: 1,
    local_networks: [{ network_id: "alpha", display_name: "Labs", can_invite: false }],
  } }));
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByRole("button", { name: /Invite someone/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Approve and create invite" })).toHaveCount(0);
  await openSection(page, "Overview");
  await expect(page.getByRole("button", { name: /Invite someone|Review a request/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Add an agent" })).toBeVisible();
  expect(calls).toEqual([]);
});

for (const empty of [false, true]) test(`Swarm opens the scoped picker and focus invalidates the selection (empty=${empty})`, async ({ page }) => {
  const { calls } = await openNetwork(page, "manual");
  let reads = 0;
  await page.route("**/broker/register", route => {
    expect(route.request().postDataJSON()).toEqual({ list_owned: true, offset: 0 });
    const refreshed = reads++ > 0;
    const agents = refreshed && empty ? [] : [{ name: refreshed ? "Another agent" : "Research", uaid }];
    return route.fulfill({ json: { agents, more: false } });
  });
  await page.goto("/clusters/alpha?guardDaemon=http://127.0.0.1:4175");
  await page.getByRole("button", { name: "Add an agent" }).click();
  await expect(page.getByRole("heading", { name: "Add an agent to a Cluster" })).toBeFocused();
  await expect(page.getByLabel("Cluster for registration")).toBeDisabled();
  await page.getByLabel(/Link an existing agent/).check();
  const picker = page.getByRole("combobox", { name: "Registered agent" });
  await expect(picker).toHaveValue(uaid);
  await page.evaluate(() => window.dispatchEvent(new Event("blur")));
  await expect(page.getByLabel("Agent name", { exact: true })).toHaveCount(0);
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  if (empty) await expect(page.getByText(/No registered agents found/)).toBeVisible();
  else {
    await expect(picker.locator("option")).toHaveText(["Choose from your account", "Another agent"]);
    await expect(picker).toHaveValue("");
  }
  await expect(page.getByLabel("Agent name", { exact: true })).toHaveCount(0);
  expect(calls).toEqual([]);
});

test("free lookup can retry, page and distinguish names without buying", async ({ page }) => {
  const { calls, openTab } = await openNetwork(page, "manual");
  let attempts = 0;
  await page.route("**/broker/register", route => {
    const body = route.request().postDataJSON();
    expect(body).toEqual({ list_owned: true, offset: attempts < 2 ? 0 : 20 });
    attempts++;
    if (attempts === 1) return route.fulfill({ status: 503, json: {} });
    if (attempts === 2) return route.fulfill({ json: { agents: [], more: true } });
    return route.fulfill({ json: { agents: [{ name: "Café Lab", uaid: "uaid:one:12345678" },
      { name: "Cafe\u0301  LAB", uaid: "uaid:two:12345678" }, { name: null, uaid }], more: false } });
  });
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Add an agent to a Cluster" });
  await panel.getByLabel(/Link an existing agent/).check();
  await expect(panel.getByRole("alert")).toContainText("Nothing was linked");
  await page.evaluate(() => window.dispatchEvent(new Event("blur")));
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await panel.getByRole("button", { name: "More agents" }).click();
  await expect(panel.getByRole("alert")).toHaveCount(0);
  const picker = panel.getByRole("combobox", { name: "Registered agent" });
  await expect(picker.locator("option")).toHaveText(["Choose from your account", "Café Lab · 21 · …12345678",
    "Cafe\u0301 LAB · 22 · …12345678", /Registered agent · 23/]);
  await picker.selectOption({ index: 2 });
  await expect(picker).toHaveValue("uaid:two:12345678");
  await expect(panel.getByLabel("Agent name")).toHaveValue("Cafe\u0301  LAB");
  await picker.selectOption({ index: 3 });
  await expect(panel.getByLabel("Agent name")).toHaveValue("");
  expect(calls).toEqual([]);
});

for (const outcome of ["success", "device", "reconnect", "wrong address", "blur", "lost", "changed", "wrong runtime", "invalid status", "uncertain"]) test(`link and connect an owned identity without a purchase (${outcome})`, async ({ page }) => {
  const lost = outcome === "lost";
  await page.setViewportSize({ width: 375, height: 800 });
  const { calls, openTab } = await openNetwork(page, "manual");
  const link = { display_name: "Research", declared_provider: "other", link_existing_uaid: uaid };
  const device = outcome === "device";
  const deviceRef = "device:" + "d".repeat(64);
  if (device) {
    await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
      enabled: true, enrollment_auth: "cloud_dpop_v1", networks: 1,
      local_networks: [{ network_id: "alpha", display_name: "Labs", can_invite: true, device_enrollment_ref: deviceRef }],
    } }));
    await page.route("**/v1/swarm", route => route.fulfill({ json: {
      schema: "guard-swarm-snapshot.v1", epoch: "one", observed_at_ms: 1, adapters: [],
      discovery: { state: "ready", limited: false, detail: "" }, agents: [makeAgent({ origin: "observed",
        controls: { message: false, stop: false, steer: false, interrupt: false } })],
    } }));
    await page.goto("/clusters/alpha?guardDaemon=http://127.0.0.1:4175");
  }
  await page.route("**/broker/quote", route => {
    expect(route.request().postDataJSON()).toEqual({ ...selection, ...link, agent_ref: device ? deviceRef : selection.agent_ref });
    return route.fulfill({ json: { intent_id, quote_id: null, registration_fee_credits: 0,
      expires_at: new Date(Date.now() + 60000).toISOString(),
      billing: { account_suffix: "aa11bb22", workspace_suffix: "cc33dd44" } } });
  });
  let linked = !lost;
  let checks = 0;
  await page.route("**/broker/register", async route => {
    if (route.request().postDataJSON().list_owned) {
      expect(route.request().postDataJSON()).toEqual({ list_owned: true, offset: 0 });
      return route.fulfill({ json: { agents: [{ name: "Research", uaid }], more: false } });
    }
    expect(route.request().postDataJSON()).toEqual({ intent_id, ...link });
    expect(await page.evaluate(key => JSON.parse(sessionStorage.getItem(key)!), storageKey)).toEqual({
      intent_id, display_name: link.display_name, declared_provider: "other", quote_id: null, accepted_fee_credits: 0,
    });
    if (lost) return route.abort();
    if (outcome === "blur") await page.evaluate(() => window.dispatchEvent(new Event("blur")));
    return route.fulfill({ json: { intent_id, runtime_id: runtimeId, uaid, registration: "linked" } });
  });
  await page.route("**/broker/intent", route => {
    const body = route.request().postDataJSON();
    if (body.check_link) checks++;
    expect(body).toEqual({ intent_id, quote_id: null, ...(body.check_link ? { check_link: true } : {}) });
    if (!linked) return route.fulfill({ json: { runtime_id: null, confirmed: true, expired: false } });
    const runtime_id = outcome === "changed" ? "42987862-f629-46d6-8242-66e7d74a8584" : runtimeId;
    const connected = outcome === "invalid status" ? "false" : outcome === "reconnect" || outcome === "wrong address";
    return route.fulfill({ json: { runtime_id, confirmed: true, expired: !lost, connected } });
  });
  let pairAttempts = 0;
  if (outcome === "wrong address") await page.route("**/broker/pair", route => {
    pairAttempts++;
    return route.fulfill({ json: { state: "paired", runtime_id: runtimeId, relay_uaid: "uaid:aid:other" } });
  });
  if (outcome === "wrong runtime") await page.route("**/broker/pair", route => route.fulfill({ json: {
    state: "paired", relay_uaid: uaid, runtime_id: "42987862-f629-46d6-8242-66e7d74a8584",
  } }));
  if (outcome === "uncertain") await page.route("**/broker/pair", async route => {
    pairAttempts++;
    await page.route("**/broker/intent", intent => intent.fulfill({ json: {
      runtime_id: runtimeId, confirmed: true, expired: false, connected: true,
    } }));
    return route.abort();
  });
  await openTab("Agents");
  if (device) await page.getByRole("button", { name: "Register or link a cloud identity" }).click();
  const panel = page.getByRole("region", { name: device ? "Cloud registration" : "Add an agent to a Cluster" });
  const connectedNotice = panel.getByText("Connected. You can now set up messaging in your Cluster.");
  if (device) {
    await expect(panel).toContainText("This device · Labs");
    await expect(panel.getByLabel(/Link an existing agent/)).toBeChecked();
    await expect(panel.getByLabel("Managed agent")).toHaveCount(0);
    await expect(panel.getByLabel("Cluster for registration")).toHaveCount(0);
    await expect(panel).not.toContainText("Open Swarm");
  } else {
    await expect(panel.getByLabel("Managed agent")).toHaveValue(selection.agent_ref);
    await expect(panel.getByLabel("Cluster for registration")).toHaveValue("alpha");
  }
  if (!device) await panel.getByLabel(/Link an existing agent/).check();
  await expect(panel.getByRole("combobox", { name: "Registered agent" })).toHaveValue(uaid);
  await expect(panel.getByLabel("Agent name")).toHaveValue("Research");
  await panel.getByRole("button", { name: "Review existing identity" }).click();
  await expect(panel.getByText(/verify ownership/)).toBeVisible();
  await expect(panel.getByText(/No credits will be spent/)).toBeVisible();
  expect(calls).toEqual([]);
  await panel.getByRole("button", { name: "Link and connect for free" }).click();
  if (device || outcome === "success" || outcome === "reconnect") {
    await expect(connectedNotice).toBeVisible();
    expect(calls).toEqual([{ action: "pair", body: { intent_id, runtime_id: runtimeId } }]);
    expect(await page.evaluate(key => sessionStorage.getItem(key), storageKey)).toBeNull();
    return;
  }
  if (["changed", "wrong runtime", "wrong address", "invalid status", "uncertain"].includes(outcome)) {
    await expect(panel.getByRole("alert")).toContainText(outcome === "uncertain" ? "Connection unconfirmed" : "could not verify");
    await expect(connectedNotice).toHaveCount(0);
    if (outcome === "wrong address") expect(pairAttempts).toBe(1);
    if (outcome === "uncertain") {
      await panel.getByRole("button", { name: "Check saved registration" }).click();
      await expect(connectedNotice).toBeVisible();
      expect(pairAttempts).toBe(1);
    }
    expect(calls).toEqual([]);
    return;
  }
  if (lost) await expect(panel.getByRole("alert")).toBeVisible();
  else await expect(panel.getByRole("button", { name: "Connect agent", exact: true })).toBeVisible();
  expect(calls).toEqual([]);
  expect(await page.evaluate(key => sessionStorage.getItem(key), storageKey)).not.toContain(uaid);
  await page.reload();
  await openTab("Agents");
  if (lost) {
    const check = panel.getByRole("button", { name: "Check link status" });
    await expect(check).toBeEnabled();
    expect(checks).toBe(0);
    await check.click();
    await expect(panel.getByRole("alert")).toContainText("waiting for the link receipt");
    linked = true;
    await check.click();
  } else await panel.getByRole("button", { name: "Check registration", exact: true }).click();
  await panel.getByRole("button", { name: "Connect agent" }).click();
  await expect(connectedNotice).toBeVisible();
  expect(calls.map(c => c.action)).toEqual(["registration", "pair"]);
  expect(checks).toBe(lost ? 2 : 0);
});
