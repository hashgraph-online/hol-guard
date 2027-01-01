import { expect, test, type Page, type Route } from "@playwright/test";
import { openEnabledNetworks } from "./network-settings-fixture";
import { defaultSettingsPayload } from "./fixture-states";

test("a note keeps its sending device through roster changes and invalidates a changed review", async ({ page }) => {
  await page.clock.install();
  await openEnabledNetworks(page);
  await page.setViewportSize({ width: 375, height: 812 });
  let sender = "device-0123456789abcdef";
  let epoch = 3;
  let address = "uaid:aid:first";
  let app = "opencode";
  const writes: string[] = [];
  let added = false;
  await page.route("**/v1/agent-network/agents", route => {
    if (route.request().method() === "POST") {
      expect(route.request().postDataJSON()).toEqual({ network_id: "alpha", device_ref: "device:" + "e".repeat(64), local_app: "opencode" });
      added = true;
      return route.fulfill({ json: { state: "local", network_id: "alpha", agent_id: "local-test" } });
    }
    return route.fulfill({ json: { recovery_required: false, items: added ? [{
      agent_id: "local-test", network_id: "alpha", state: "local", provider: "opencode", display_name: "This device", fingerprint_prefix: "",
    }] : [] } });
  });
  await page.route("**/v1/settings", route => route.fulfill({ json: { ...defaultSettingsPayload, settings: {
    ...defaultSettingsPayload.settings, network_alpha_eligible: true, experimental_agent_networks_enabled: true,
    approval_gate: { enabled: true, configured: true, fail_closed: false, cooldown_active: false },
  } } }));
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: 1, desktop_apps: ["muse"], enrollment_auth: "cloud_dpop_v1",
    enrollment_available: false,
    local_networks: [{ network_id: "alpha", display_name: "Design", mls_epoch: epoch, device_enrollment_ref: "device:" + "e".repeat(64),
      context_recipients: [{ key_id: sender, uaid: address }, { key_id: "peer", uaid: "uaid:aid:peer-" + epoch }] }],
  } }));
  const note = { package_id: "note-1", revision: 1, disclosure_class: "summary", expires_at: "2099-01-01T00:00:00Z" };
  const digest = "a".repeat(64);
  await page.route("**/v1/agent-network/context/proposals", route => route.fulfill({ json: { items: [
    { package: note, state: "quarantined", contains_local_evidence: true,
      verified_source: { network_id: "alpha", sender_key_id: sender, ciphertext_digest: digest } },
    { package: { ...note, package_id: "note-2" }, state: "quarantined" },
  ] } }));
  await page.route("**/v1/agent-network/context/proposals/*/preview", route => route.fulfill({ json: {
    package_id: note.package_id, ciphertext_digest: digest, documents: [{ id: "doc", text: "Shared draft" }],
    sender: { name: "River", profile_tag: "a".repeat(64) },
  } }));
  await page.route("**/v1/context-assistance/workspace*", route => {
    const { action, update } = route.request().postDataJSON().input;
    if (action === "cluster_draft" && update === undefined) {
      return route.fulfill({ json: { schema: "guard-cigar-workspace-result.v1", data_role: true, result: { revision: digest, message: "" } } });
    }
    if (action !== "list" && action !== "list_agents") writes.push(action);
    return route.fulfill({ json: { schema: "guard-cigar-workspace-result.v1", data_role: true, result: { scopes: [{
      scope_id: "scope", app: "dashboard", workspace: "Design project", revoked: false, retained_contexts: 0,
      policy_revision: digest, sources: [], network_context_admission: true, network_context_workspace_id: "local",
    }, {
      scope_id: "second", app, workspace: "Design project", revoked: false, retained_contexts: 0,
      policy_revision: digest, sources: [], network_context_admission: true, network_context_workspace_id: "other",
    }] } } });
  });
  await page.getByText("Browse Clusters", { exact: true }).click();
  await page.getByRole("list", { name: "Local Clusters" }).getByRole("button", { name: "Design" }).click();
  await page.getByRole("button", { name: "Add an agent" }).click();
  await expect(page.getByRole("heading", { name: "Choose your agents" })).toBeFocused();
  await expect(page.getByText(/Cloud registration isn’t active/)).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Get registration quote" })).toHaveCount(0);
  expect(added).toBe(false);
  await expect(page.getByRole("button", { name: "Add OpenCode" })).toBeEnabled();
  await page.getByRole("button", { name: "Add OpenCode" }).press("Enter");
  await page.getByRole("button", { name: /Review notes for Design project/ }).press("Enter");
  await expect(page.getByLabel("Save to project", { exact: true })).toHaveValue("second");
  const admit = page.getByRole("button", { name: "Add to project" });
  await expect(admit).toBeDisabled();
  await page.route("**/v1/agent-network/context/proposals/*/preview", route => route.fulfill({ json: {
    package_id: note.package_id, ciphertext_digest: digest, documents: [],
  } }), { times: 1 });
  await page.getByRole("button", { name: "Preview note" }).press("Enter");
  await expect(page.getByText(/Guard couldn’t show this note/)).toBeVisible();
  await expect(admit).toBeDisabled();
  await page.getByRole("button", { name: "Preview note" }).press("Enter");
  await expect(admit).toBeEnabled();
  await page.getByRole("button", { name: "Hide preview" }).press("Enter");
  await expect(admit).toBeDisabled();
  expect(writes).toEqual([]);
  await page.getByRole("navigation", { name: "Cluster sections" }).getByRole("button", { name: "Agents" }).click();
  await page.getByRole("button", { name: "View in Guard" }).press("Enter");
  await expect(page.getByText("Shared draft")).toHaveCount(0);
  await expect(page.getByText("Locally staged · Sender unverified")).toBeVisible();
  await expect(page.getByText(note.package_id, { exact: true })).toBeHidden();
  await page.locator("details").filter({ hasText: note.package_id }).getByText("Message details").press("Enter");
  await expect(page.getByText(note.package_id, { exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
  await expect(page.getByText("From " + sender, { exact: true })).toHaveCount(1);
  await expect(page.getByText("River", { exact: true })).toHaveCount(0);
  const reply = page.getByRole("button", { name: "Reply to this device" });
  await expect(reply).toHaveCount(0);
  await page.getByRole("button", { name: "Preview note" }).press("Enter");
  await expect(page.getByText("River", { exact: true })).toBeVisible();
  await page.getByText("Profile at send time").click();
  await expect(page.getByText("a".repeat(64), { exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
  await expect(page.getByText("Shared draft")).toBeVisible();
  const recipient = page.getByRole("combobox", { name: "Recipient" });
  const draft = page.getByRole("textbox", { name: /^Context/ });
  await reply.press("Enter");
  await expect(recipient).toHaveValue(sender);
  await expect(page.getByRole("combobox", { name: "Send from" }).first()).toBeFocused();
  await expect(draft).toHaveValue("");
  await expect(draft).toHaveAccessibleDescription(/Other members have the group keys/);
  await recipient.selectOption("peer");
  await draft.fill("Unrelated draft");
  const canReload = () => page.evaluate(() => window.dispatchEvent(new Event("beforeunload", { cancelable: true })));
  expect(await canReload()).toBe(false);
  await reply.press("Enter");
  await expect(page.getByText(/Finish your current draft/)).toBeVisible();
  await expect(recipient).toHaveValue("peer");
  await expect(draft).toHaveValue("Unrelated draft");
  await draft.fill("");
  expect(await canReload()).toBe(true);
  await reply.press("Enter");
  await expect(recipient).toHaveValue(sender);
  address = "uaid:aid:replacement";
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByRole("combobox", { name: "Recipient" })).toContainText(address);
  await expect(recipient).toHaveValue("");
  await expect(page.getByText("From " + sender, { exact: true })).toBeVisible();
  const target = page.getByLabel("Save to project", { exact: true });
  await expect(target.locator("option")).toHaveText(["Choose a saved project", "Project prompts · Design project", "OpenCode · Design project"]);
  await target.selectOption("second");
  await page.getByRole("button", { name: "Add to project" }).press("Enter");
  const dialog = page.getByRole("dialog");
  await expect(dialog).toHaveAccessibleDescription(/OpenCode · Design project/);
  for (const [provider, label] of [["muse", "Muse Code"], ["grok", "Grok CLI"]]) {
    app = provider;
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(dialog).toHaveCount(0);
    await expect(target).toHaveValue("");
    await expect(target).toBeFocused();
    await expect(target.locator("option").last()).toHaveText(label + " · Design project");
    await target.selectOption("second");
    await page.getByRole("button", { name: "Add to project" }).press("Enter");
    await expect(dialog).toHaveAccessibleDescription(new RegExp(label + " · Design project"));
  }
  await dialog.getByRole("button", { name: "Go back" }).press("Enter");
  expect(writes).toEqual([]);
  await target.selectOption("scope");
  await admit.press("Enter");
  // The box moves focus to the password once it opens.
  await expect(dialog.getByLabel("Approval password")).toBeFocused();
  await dialog.getByRole("button", { name: "Go back" }).press("Enter");
  await expect(admit).toBeFocused();
  await admit.press("Enter");
  await expect(dialog).toContainText(sender);
  await expect(dialog).toHaveAccessibleDescription(/Project prompts · Design project/);
  await expect(dialog).not.toContainText(address);
  epoch++;
  await page.clock.fastForward(10_100);
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(dialog).toHaveCount(0);
  await expect(page.getByText("Shared draft")).toHaveCount(0);
  await expect(page.getByText("River", { exact: true })).toHaveCount(0);
  await expect(admit).toBeDisabled();
  await page.getByRole("button", { name: "Preview note" }).press("Enter");
  await expect(page.getByText("Shared draft")).toBeVisible();
  await admit.press("Enter");
  await expect(dialog).toContainText(sender);
  sender = "device-fedcba9876543210";
  await page.clock.fastForward(10_100);
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(dialog).toHaveCount(0);
  await expect(page.getByText("Shared draft")).toHaveCount(0);
  await expect(page.getByText("From " + sender, { exact: true })).toBeVisible();
  await page.getByRole("combobox", { name: "Recipient" }).selectOption(sender);
  await page.getByRole("combobox", { name: "Send from" }).first().selectOption("scope");
  await draft.fill("Private reply");
  const send = page.getByRole("button", { name: "Approve and send" });
  await send.press("Enter");
  const proof = dialog.getByLabel("Approval password");
  await proof.fill("fixture proof");
  epoch++;
  await page.clock.fastForward(10_100);
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(dialog).toHaveCount(0);
  await expect(page.getByText(/Cluster keys changed. Your draft/)).toBeVisible();
  await expect(draft).toHaveValue("Private reply");
  await send.press("Enter");
  await expect(proof).toHaveValue("");
  let hold!: (route: Route) => void;
  const encryption = new Promise<Route>(resolve => { hold = resolve; });
  await page.route("**/agent-network/encrypt", hold);
  await proof.fill("fresh proof");
  await dialog.getByRole("button", { name: "Approve and send" }).click();
  const request = await encryption;
  epoch++;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.locator("option").filter({ hasText: "uaid:aid:peer-" + epoch })).toHaveCount(1);
  await request.fulfill({ status: 503, json: {} });
  await expect(dialog).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: "Recipient" })).toHaveValue(sender);
  await expect(draft).toHaveValue("Private reply");
  expect(writes).toEqual([]);
});

type ConversationFixtureState = "running" | "stopped" | "complete";
type LookupState = "missing" | "timeout" | "held-timeout" | "present";

async function openConversationFixture(page: Page, state: ConversationFixtureState) {
  await openEnabledNetworks(page);
  const device = "device:" + "e".repeat(64);
  const digest = "a".repeat(64);
  const apps = ["codex", "cursor"] as const;
  const replies = [
    { app: "codex", text: "First fixture reply" },
    { app: "cursor", text: "Final fixture answer" },
  ];
  const note = { id: "saved-answer", text: "Cluster reply from cursor\nFinal fixture answer" };
  const writes: unknown[] = [];
  const reads: string[] = [];
  let lookup: LookupState = "missing";
  let release!: () => void;
  const held = new Promise<void>(resolve => { release = resolve; });
  await page.route("**/v1/settings", route => route.fulfill({ json: {
    ...defaultSettingsPayload, settings: {
      ...defaultSettingsPayload.settings,
      network_alpha_eligible: true, experimental_agent_networks_enabled: true,
      approval_gate: { enabled: true, configured: true, fail_closed: false, cooldown_active: false },
    },
  } }));
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: 1, enrollment_auth: "cloud_dpop_v1", enrollment_available: false,
    local_networks: [{ network_id: "alpha", display_name: "Conversation fixture", mls_epoch: 3,
      device_enrollment_ref: device, local_app_setup: true }],
  } }));
  await page.route("**/v1/agent-network/agents", route => route.fulfill({ json: {
    recovery_required: false, items: apps.map(app => ({
      agent_id: app + "-local", network_id: "alpha", state: "local", provider: app,
      display_name: app, fingerprint_prefix: "",
    })),
  } }));
  await page.route("**/v1/context-assistance/workspace*", async route => {
    const body = route.request().postDataJSON();
    const { action, scope_id } = body.input;
    const respond = (result: unknown) => route.fulfill({ json: {
      schema: "guard-cigar-workspace-result.v1", data_role: true, result,
    } });
    if (action === "list") return respond({ scopes: apps.map(app => ({
      scope_id: "scope-" + app, app, workspace: app + " project", policy_revision: digest,
      sources: [], retained_contexts: 0, revoked: false, network_context_admission: true,
      sharing: { mode: "shared_broker", notes: { read: true, propose: true, documents: 1, revision: {
        epoch: digest, version: "1",
      } }, client_lease_seconds: 300 },
    })) });
    if (action === "list_agents") return respond({ agent_sessions: apps.map(app => ({
      session_id: "session-" + app, scope_id: "scope-" + app, phase: "authorized", expires_in_seconds: 300,
    })) });
    if (action === "cluster_draft" && !body.input.update) return respond({ revision: "empty", message: "" });
    if (action === "cluster_thread") return respond({ thread: {
      thread_id: "fixture-thread", folders: apps.map(app => app + " project"),
      follow_up_scopes: apps.map(app => "scope-" + app), participants: apps,
      message: "Original fixture request", note: { from: "codex", text: "Shared fixture context" },
      replies: state === "complete" ? replies : replies.slice(0, 1),
      next: state === "complete" ? null : "cursor", ended: state === "stopped", requested: false,
    } });
    if (action === "cluster_notes") {
      reads.push(scope_id);
      if (lookup === "held-timeout") await held;
      if (lookup === "timeout" || lookup === "held-timeout") return route.abort("timedout");
      return respond({ revision: { epoch: digest, version: "1" },
        notes: lookup === "present" && scope_id === "scope-cursor" ? [note] : [] });
    }
    writes.push(body);
    if (action === "save_cluster_reply") return respond({ saved: true });
    return route.fulfill({ status: 400, json: { code: "fixture_unexpected_action" } });
  });
  await page.goto("/clusters/alpha?guardDaemon=http://127.0.0.1:4175");
  const group = page.getByRole("region", { name: "Group conversation" });
  await expect(group).toBeVisible();
  return { group, writes, reads, setLookup: (value: LookupState) => { lookup = value; },
    setState: (value: ConversationFixtureState) => { state = value; }, release };
}

for (const state of ["running", "stopped"] as const) {
  test(`a ${state} cluster conversation shows partial replies without a disclosure click`, async ({ page }) => {
    const { group, writes } = await openConversationFixture(page, state);
    await expect(group.getByText("Original fixture request")).toBeVisible();
    await expect(group.getByText("Shared fixture context")).toBeVisible();
    await expect(group.getByText("First fixture reply", { exact: true })).toBeVisible();
    await expect(group.getByText("Answer from", { exact: false })).toHaveCount(0);
    await expect(group.getByRole("status").filter({
      hasText: state === "running" ? "Waiting for Cursor" : "Conversation ended before Cursor replied.",
    })).toBeVisible();
    if (state === "running") await expect(group.getByRole("button", { name: "Stop waiting" })).toBeVisible();
    else await expect(group.getByRole("button", { name: "Stop waiting" })).toHaveCount(0);
    expect(writes).toEqual([]);
  });
}

test("a completed cluster leads with the final answer and follows up without saving or sending until confirmed", async ({ page }) => {
  const { group, writes, reads, setLookup, release } = await openConversationFixture(page, "complete");
  await expect(group.getByText("Answer from Cursor", { exact: true })).toBeVisible();
  await expect(group.getByText("Final fixture answer", { exact: true })).toBeVisible();
  await expect(group.getByText("Original fixture request")).toBeVisible();
  await expect(group.getByText("Shared fixture context")).toBeHidden();
  await expect(group.getByText("First fixture reply", { exact: true })).toBeHidden();
  const history = group.getByText("See how they answered", { exact: true });
  await history.click();
  await expect(group.getByText("Shared fixture context")).toBeVisible();
  await expect(group.getByText("First fixture reply", { exact: true })).toBeVisible();
  await expect(group.getByText("Final fixture answer", { exact: true })).toHaveCount(1);
  const historyBody = history.locator("xpath=..");
  await expect(historyBody).toContainText(/Shared fixture context[\s\S]*First fixture reply/);
  await history.click();

  const follow = group.getByRole("button", { name: "Follow up", exact: true });
  const save = group.getByRole("button", { name: "Save reply", exact: true });
  await follow.click();
  await expect(group.getByText("Save this answer to use it in your next request.")).toBeVisible();
  await expect(save).toBeVisible();
  await group.getByText("Save to Cursor’s memory", { exact: true }).click();
  await expect(save).toBeHidden();
  await follow.click();
  await expect(save).toBeVisible();
  expect(reads).toEqual(["scope-cursor", "scope-cursor"]);
  expect(writes).toEqual([]);

  await save.click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("Other chats with access to this project can read the saved reply.");
  expect(writes).toEqual([]);
  await dialog.getByLabel("Approval password").fill("fixture approval");
  await dialog.getByRole("button", { name: "Save reply", exact: true }).click();
  await expect(group.getByText("Saved to Cursor’s memory", { exact: true })).toBeVisible();
  expect(writes).toEqual([{
    input: { action: "save_cluster_reply", network_id: "alpha", thread_id: "fixture-thread",
      app: "cursor", text: "Final fixture answer" },
    approval_password: "fixture approval",
  }]);

  setLookup("timeout");
  await follow.click();
  await expect(group.getByRole("alert").filter({ hasText: "Couldn’t check saved replies. Try again." })).toBeVisible();
  await expect(group.getByText("Saved to Cursor’s memory", { exact: true })).toBeVisible();
  await expect(save).toBeHidden();
  expect(writes).toHaveLength(1);

  await history.click();
  setLookup("held-timeout");
  try {
    await group.getByRole("button", { name: "Follow up on Codex’s reply", exact: true }).click();
    await expect.poll(() => reads.at(-1)).toBe("scope-codex");
    await history.click();
    await expect(group.getByText("First fixture reply", { exact: true })).toBeHidden();
    release();
    await expect(group.getByRole("alert").filter({ hasText: "Couldn’t check saved replies. Try again." })).toBeVisible();
  } finally {
    release();
  }
  expect(writes).toHaveLength(1);

  setLookup("present");
  await follow.click();
  await expect(group.getByText("Each agent saves a copy. Other chats with project access can see it.")).toBeVisible();
  const composer = group.getByRole("textbox", { name: "Message to agents" });
  await expect(composer).toHaveValue("");
  await expect(composer).toBeFocused();
  await expect(group.locator("blockquote").filter({ hasText: /^Cluster reply from cursor\s+Final fixture answer$/ })).toBeVisible();
  await expect(group.getByRole("button", { name: "Send to 2 agents", exact: true })).toBeDisabled();
  expect(reads.at(-1)).toBe("scope-cursor");
  expect(writes).toHaveLength(1);
});

test("a completed conversation keeps an earlier reply's pending save approval visible and bound", async ({ page }) => {
  const { group, writes, setState } = await openConversationFixture(page, "running");
  await group.getByText("Save to Codex’s memory", { exact: true }).click();
  await group.getByRole("button", { name: "Save reply", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("heading", { name: "Save to Codex’s memory", exact: true })).toBeVisible();
  expect(writes).toEqual([]);
  setState("complete");
  await expect(group.getByText("Answer from Cursor", { exact: true })).toBeVisible({ timeout: 10000 });
  await expect(group.getByText("First fixture reply", { exact: true })).toBeHidden();
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("heading", { name: "Save to Codex’s memory", exact: true })).toBeVisible();
  expect(writes).toEqual([]);
  await dialog.getByLabel("Approval password").fill("fixture earlier approval");
  await dialog.getByRole("button", { name: "Save reply", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await group.getByText("See how they answered", { exact: true }).click();
  await expect(group.getByText("Saved to Codex’s memory", { exact: true })).toBeVisible();
  expect(writes).toEqual([{
    input: { action: "save_cluster_reply", network_id: "alpha", thread_id: "fixture-thread",
      app: "codex", text: "First fixture reply" },
    approval_password: "fixture earlier approval",
  }]);
});
