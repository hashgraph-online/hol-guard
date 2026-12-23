import { expect, test, type Route } from "@playwright/test";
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
    enrollment_provisioned: false,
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
    const { action } = route.request().postDataJSON().input;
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
  await expect(page.getByRole("heading", { name: "Use an app on this device" })).toBeFocused();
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
  await expect(page.getByRole("combobox", { name: "CIGAR project" }).first()).toBeFocused();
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
  await page.getByRole("combobox", { name: "CIGAR project" }).first().selectOption("scope");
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
