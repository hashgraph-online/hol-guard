import { errors, expect, test, type Page, type Route } from "@playwright/test";
import { openEnabledNetworks } from "./network-settings-fixture";
import { freeStateSnapshot } from "./fixture-states";

test("only unsent approvals can be canceled and a racing submit is never reported as canceled", async ({ page }) => {
  await openEnabledNetworks(page);
  await page.setViewportSize({ width: 375, height: 812 });
  const calls: string[] = [];
  const sends = ["a", "b", "c"].map((id, index) => ({
    message_id: id, recipient_uaid: "uaid:aid:peer-" + id, state: index === 2 ? "accepted" : "approved",
    can_cancel: index === 0, binding: { network_id: "team", recipient_key_id: id, effect_digest: id.repeat(64) },
  }));
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: 1, local_networks: [{ network_id: "team", display_name: "Team", mls_epoch: 3,
      pending_context_sends: sends.length ? [...sends, { ...sends[0], message_id: "foreign",
        recipient_uaid: "foreign-canary", binding: { ...sends[0].binding, network_id: "other" } }] : [] }],
  } }));
  await page.route("**/v1/agent-network/context/proposals", route => route.fulfill({ json: { items: [] } }));
  await page.route("**/v1/agent-network/hooks/**", route => {
    calls.push(new URL(route.request().url()).pathname);
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({});
    if (calls.length === 1) return route.fulfill({ status: 409, json: { error: "private-canary" } });
    return route.fulfill({ json: { state: "canceled", effect_digest: "a".repeat(64) } });
  });
  await page.getByText("Browse Clusters", { exact: true }).click();
  await page.getByRole("button", { name: "Team", exact: true }).click();
  await page.getByRole("navigation", { name: "Cluster sections" }).getByRole("button", { name: "Context" }).click();
  const cancel = page.getByRole("button", { name: "Cancel send" });
  await expect(page.getByText(/couldn’t match some pending sends/)).toBeVisible();
  await expect(page.getByText("foreign-canary")).toHaveCount(0);
  await expect(cancel).toHaveCount(1);
  await expect(page.getByText("Waiting to send", { exact: true })).toHaveCount(1);
  await expect(page.getByText("Waiting for send confirmation", { exact: true })).toHaveCount(1);
  await cancel.press("Enter");
  await expect(page.getByText(/couldn’t confirm cancellation/i)).toBeVisible();
  await expect(page.getByText("private-canary")).toHaveCount(0);
  await cancel.click();
  await expect(page.getByText("Send canceled before delivery started.")).toBeVisible();
  await expect(cancel).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Resume delivery" })).toHaveCount(1);
  await expect(page.getByRole("button", { name: "Check delivery" })).toHaveCount(1);
  expect(calls).toEqual(Array(2).fill("/v1/agent-network/hooks/effect/" + "a".repeat(64) + "/cancel"));
  let attempts = 0;
  await page.route("**/v1/agent-network/hooks/effect", route => {
    attempts++;
    expect(route.request().postDataJSON()).toEqual({ effect: "Submit", binding: sends[1].binding });
    return route.fulfill({ status: 503, json: {} });
  });
  await page.getByRole("button", { name: "Resume delivery" }).click();
  await expect(page.getByText(/couldn’t confirm the send/)).toBeVisible();
  await page.getByRole("button", { name: "Back to pending sends" }).press("Enter", { timeout: 3000 });
  const pending = page.getByRole("list", { name: "Pending context sends" });
  await expect(pending.getByRole("listitem")).toHaveCount(2);
  await expect(pending).toContainText(sends[1].recipient_uaid);
  await expect(pending).toContainText(sends[2].recipient_uaid);
  expect(attempts).toBe(1);
  await pending.getByRole("button", { name: "Resume delivery" }).click();
  await expect(page.getByText(/couldn’t confirm the send/)).toBeVisible();
  sends.length = 0;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByText(/This send is no longer pending/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Resume delivery" })).toHaveCount(0);
  await page.getByRole("button", { name: "Dismiss delivery details" }).press("Enter", { timeout: 5000 });
  await expect(pending).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Delivery details" })).toHaveCount(0);
  expect(attempts).toBe(2);
  expect(calls).toHaveLength(2);
});

for (const outcome of ["acknowledged", "peer_verified"] as const) {
  test(`an editable connection check requires approval before delivery (${outcome})`, async ({ page }) => {
    await checkDelivery(page, outcome);
  });
}

for (const stage of ["encrypt", "workspace-grant"]) {
  test(`changing workspace during ${stage} clears the draft and stops the next step`, async ({ page }) => {
    await page.clock.install();
    const { calls, note, send, envelope, binding } = await openDraft(page);
    let workspace = "first";
    await page.route("**/v1/runtime**", route => route.fulfill({ json: {
      ...freeStateSnapshot, cloud_state: "paired_active", cloud_workspace_id: workspace,
      cloud_user_profile: { display_name: "River", email: "same", avatar_url: "" },
    } }));
    async function refresh(elapsed = 12_100) {
      const response = page.waitForResponse(r => new URL(r.url()).pathname === "/v1/runtime");
      await page.clock.fastForward(elapsed);
      await response;
    }
    await refresh();
    await expect(note).toHaveValue("Edited check");
    const path = stage === "encrypt" ? "**/agent-network/encrypt" : "**/context-assistance/workspace-grant";
    if (stage !== "encrypt") await page.route("**/agent-network/encrypt", route => route.fulfill({ json: { envelope } }));
    let hold!: (route: Route) => void;
    const pending = new Promise<Route>(resolve => { hold = resolve; });
    await page.route(path, hold);
    // Switch at the next runtime poll, before the local request timeout.
    await page.clock.fastForward(7_000);
    await send.click();
    const route = await pending;
    workspace = "second";
    await refresh(5_100);
    await expect(note).toHaveValue("");
    await expect(page.getByRole("combobox", { name: "Recipient" })).toHaveValue("");
    if (stage === "encrypt") {
      await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
        enabled: true, networks: 1, local_networks: [{ network_id: "team", display_name: "Team", mls_epoch: 3,
          context_recipients: [{ key_id: "peer", uaid: "uaid:aid:peer" }], mls_epoch_update_required: true }],
      } }));
    } else {
      await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
        enabled: true, networks: 1, local_networks: [{ network_id: "team", display_name: "Team", mls_epoch: 3,
          pending_context_sends: [{ message_id: "late", recipient_uaid: "uaid:aid:peer",
            state: "approved", can_cancel: true, binding }] }],
      } }));
    }
    const response = page.waitForResponse(r => r.request() === route.request());
    await route.fulfill({ json: stage === "encrypt" ? { envelope } :
      { schema: "guard-cigar-workspace-result.v1", data_role: true, result: { binding } } });
    await (await response).finished();
    if (stage === "workspace-grant") await expect(page.getByRole("button", { name: "Cancel send" })).toBeVisible();
    else await expect(page.getByText("Update Cluster keys before preparing another send.")).toBeVisible();
    await refresh();
    expect(calls).toEqual([]);
  });
}

for (const offline of [false, true]) test(`a local approval deadline keeps the draft and never submits a late reply (offline: ${offline})`, async ({ page }) => {
  await page.clock.install();
  const { calls, note, send, envelope, binding } = await openDraft(page);
  await page.route("**/agent-network/encrypt", route => route.fulfill({ json: { envelope } }));
  let hold!: (route: Route) => void;
  const pending = new Promise<Route>(resolve => { hold = resolve; });
  await page.route("**/context-assistance/workspace-grant", hold);
  await send.click();
  const grant = await pending;
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: 1, local_networks: [{ network_id: "team", display_name: "Team", mls_epoch: 3,
      context_recipients: [{ key_id: "peer", uaid: "uaid:aid:peer" }],
      pending_context_sends: [{ message_id: envelope.message_id, recipient_uaid: "uaid:aid:peer",
        state: "approved", can_cancel: true, binding }] }],
  } }));
  if (offline) await page.route("**/v1/agent-network/status", route => route.abort(), { times: 1 });
  await page.clock.fastForward(12_100);
  if (offline) {
    await expect(page.getByText("Guard could not refresh local Clusters.")).toBeVisible();
    await expect(note).toBeHidden();
    await page.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(page.getByText(/Check pending sends and choose the recipient again/)).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Recipient" })).toHaveValue("");
    await expect(send).toBeDisabled();
  } else await expect(page.getByText(/Check pending sends before you retry/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Cancel send" })).toBeVisible();
  await grant.fulfill({ json: { schema: "guard-cigar-workspace-result.v1", data_role: true,
    result: { binding, status: { message_id: envelope.message_id } } } });
  if (!offline) await expect(page.getByRole("button", { name: "Retry approval" })).toBeEnabled();
  await expect(note).toHaveValue("Edited check");
  expect(calls).toEqual([]);
});

test("rotating keys during approval stops relay submission", async ({ page }) => {
  const { calls, note, send, envelope, binding } = await openDraft(page);
  await page.route("**/agent-network/encrypt", route => route.fulfill({ json: { envelope } }));
  let hold!: (route: Route) => void;
  const pending = new Promise<Route>(resolve => { hold = resolve; });
  await page.route("**/context-assistance/workspace-grant", hold);
  await send.click();
  const grant = await pending;
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: 1, local_networks: [{ network_id: "team", display_name: "Team", mls_epoch: 4,
      context_recipients: [{ key_id: "peer", uaid: "uaid:aid:peer" }, { key_id: "new", uaid: "uaid:aid:new" }] }],
  } }));
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByRole("option", { name: "uaid:aid:new" })).toBeAttached();
  await grant.fulfill({ json: { schema: "guard-cigar-workspace-result.v1", data_role: true,
    result: { binding, status: { message_id: envelope.message_id } } } });
  await expect(page.getByText(/Cluster keys changed. Your draft/)).toBeVisible();
  await expect(note).toHaveValue("Edited check");
  expect(calls).toEqual([]);
});

test("a new address during encryption needs fresh review even at the same epoch", async ({ page }) => {
  const { calls, note, send, envelope } = await openDraft(page);
  let hold!: (route: Route) => void;
  const pending = new Promise<Route>(resolve => { hold = resolve; });
  await page.route("**/agent-network/encrypt", hold);
  await send.click();
  const request = await pending;
  let exhausted = false;
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: 1, local_networks: [{ network_id: "team", display_name: "Team", mls_epoch: 3,
      mls_epoch_update_required: exhausted,
      context_recipients: [{ key_id: "peer", uaid: "uaid:aid:replacement" }] }],
  } }));
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByRole("option", { name: "uaid:aid:replacement" })).toBeAttached();
  exhausted = true;
  await request.fulfill({ json: { envelope } });
  await expect(page.getByText(/Recipient changed/)).toBeVisible();
  await expect(note).toHaveValue("Edited check");
  await expect(send).toBeDisabled();
  await expect(page.getByText("Update Cluster keys before preparing another send.")).toBeVisible();
  await page.getByRole("combobox", { name: "Recipient" }).selectOption("peer");
  await expect(send).toBeDisabled();
  expect(calls).toEqual([]);
});

async function openDraft(page: Page, outcome: "acknowledged" | "peer_verified" = "acknowledged") {
  await openEnabledNetworks(page);
  const calls: string[] = [];
  const binding = { network_id: "team", recipient_key_id: "peer", effect_digest: "a".repeat(64) };
  const envelope = { message_id: "draft", network_id: "team", recipient_key_id: "peer", epoch: 3, ciphertext: "sealed" };
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: 1, local_networks: [{ network_id: "team", display_name: "Team", mls_epoch: 3,
      context_recipients: [{ key_id: "peer", uaid: "uaid:aid:peer" }] }],
  } }));
  await page.route("**/v1/agent-network/context/proposals", route => route.fulfill({ json: { items: [] } }));
  await page.route("**/v1/context-assistance/workspace*", route => {
    const input = route.request().postDataJSON().input;
    if (input.action !== "list") {
      expect(input).toEqual({ action: "approve_network_context_send", scope_id: "scope", recipient_uaid: "uaid:aid:peer", envelope });
      if (!calls.includes("refused")) {
        calls.push("refused");
        return route.fulfill({ status: 403, json: { error: "approval_gate_required", message: "private-approval-canary" } });
      }
      if (!calls.includes("busy")) {
        calls.push("busy");
        return route.fulfill({ status: 409, json: { error: "context_assistance_unavailable", code: "native_context_assistance_context_busy", message: "private-conflict-canary" } });
      }
      if (!calls.includes("timeout")) {
        calls.push("timeout");
        return route.fulfill({ status: 503, json: { error: "native_approval_gate_unavailable", message: "private-timeout-canary" } });
      }
      calls.push("approve");
    }
    return route.fulfill({ json: { schema: "guard-cigar-workspace-result.v1", data_role: true,
      result: input.action === "list" ? { scopes: [{ scope_id: "scope", app: "dashboard", workspace: "Project",
        revoked: false, retained_contexts: 0, policy_revision: binding.effect_digest, sources: [] }] } : { binding, status: { message_id: envelope.message_id } } } });
  });
  await page.route("**/v1/agent-network/encrypt", route => {
    const content = route.request().postDataJSON().context_documents;
    expect(content.disclosure_class).toBe("summary");
    expect(content.documents[0].text).toBe("Edited check");
    calls.push("encrypt");
    return route.fulfill({ json: { envelope: calls.length === 1 ? { ...envelope, recipient_key_id: "wrong" } : envelope } });
  });
  await page.route("**/v1/agent-network/hooks/effect", route => {
    expect(route.request().postDataJSON()).toEqual({ effect: "Submit", binding });
    if (!calls.includes("unavailable")) {
      calls.push("unavailable");
      return route.fulfill({ status: 503, json: { message: "private-relay-canary" } });
    }
    if (!calls.includes("limited")) {
      calls.push("limited");
      return route.fulfill({ status: 429, json: { message: "private-limit-canary" } });
    }
    const state = !calls.includes("unknown") ? "unknown" : calls.includes("accepted") ? outcome : "accepted";
    calls.push(state);
    return route.fulfill({ json: { review: { decision: "allow" }, dispatch: { message_id: envelope.message_id, state } } });
  });
  await page.getByText("Browse Clusters", { exact: true }).click();
  await page.getByRole("button", { name: "Team", exact: true }).click();
  await page.getByRole("navigation", { name: "Cluster sections" }).getByRole("button", { name: "Context" }).click();
  const recipient = page.getByRole("combobox", { name: "Recipient" });
  await expect(recipient).toHaveAccessibleDescription(/Other members have the group keys/);
  await recipient.selectOption("peer");
  await page.getByRole("combobox", { name: "Send from" }).selectOption("scope");
  await page.getByText("Test this connection", { exact: true }).click();
  await page.getByRole("button", { name: "Draft a connection check" }).click();
  const note = page.getByRole("textbox", { name: /^(Question|Context)/ });
  await expect(note).toBeFocused();
  await expect(note).toHaveValue(/^Connection check [0-9]{8}$/);
  await note.fill("Edited check");
  await expect(page.getByText("A person will need to review this question before replying.")).toBeVisible();
  await page.getByRole("checkbox", { name: /Ask for a reply/ }).uncheck();
  expect(calls).toEqual([]);
  const send = page.getByRole("button", { name: "Approve and send" });
  return { calls, note, send, envelope, binding };
}

test("sharing a name pins the reviewed profile and never falls back after a change", async ({ page }) => {
  const { calls, note, send } = await openDraft(page);
  await page.setViewportSize({ width: 375, height: 812 });
  const profile = { id: "d07f9877-ba15-4e99-b49a-97284ac0386e", name: "River" + "W".repeat(75), thisDevice: true, isDefault: true };
  await page.route("**/broker/pair", route => route.fulfill({ json: {
    scope: "local", account: {}, profiles: [profile,
      { ...profile, id: "d07f9877-ba15-4e99-b49a-97284ac0386f", isDefault: false },
      { ...profile, id: "other", name: "Lake", thisDevice: false, isDefault: false }],
  } }));
  await page.getByRole("button", { name: "Include a work name" }).press("Enter");
  const picker = page.getByRole("combobox", { name: "Work name" });
  await expect(picker).toHaveValue("");
  await expect(picker.locator("option")).toHaveCount(3);
  // Escaping doubles these bytes. Only the original array fits the relay budget.
  await note.fill('"'.repeat(22500));
  await expect(send).toBeEnabled();
  await picker.selectOption(profile.id);
  await expect(send).toBeDisabled();
  await expect(page.getByText(/too large after encoding/)).toBeVisible();
  await note.fill("Edited check");
  await expect(send).toBeEnabled();
  await expect(page.getByText(/This message will show/)).toContainText(profile.name);
  await expect(page.getByText(profile.id, { exact: true })).toBeVisible();
  await expect.poll(() => picker.evaluate(el => {
    const form = el.closest("fieldset")!;
    return form.scrollWidth <= form.clientWidth && form.getBoundingClientRect().right <= innerWidth;
  })).toBe(true);
  await page.route("**/agent-network/encrypt", route => {
    expect(route.request().postDataJSON().context_documents.sender).toEqual({
      scope: "local", profile_id: profile.id, name: profile.name,
    });
    return route.fulfill({ status: 409, json: { error: "network_selection_changed" } });
  });
  await send.click();
  await expect(page.getByText(/Check your work name/)).toBeVisible();
  await expect(note).toHaveValue("Edited check");
  await expect(picker).toHaveValue(profile.id);
  expect(calls).toEqual([]);
});

test("an unidentified envelope never reaches approval or discards the draft", async ({ page }) => {
  const { calls, note, send, envelope } = await openDraft(page);
  await page.route("**/agent-network/encrypt", route => route.fulfill({ json: {
    envelope: { ...envelope, message_id: undefined },
  } }));
  await send.click();
  await expect(page.getByText(/couldn’t identify this message/)).toBeVisible();
  await expect(note).toHaveValue("Edited check");
  await expect(send).toBeEnabled();
  expect(calls).toEqual([]);
});

test("only a matching approval and receipt can confirm this draft", async ({ page }) => {
  const { note, send, envelope, binding } = await openDraft(page);
  await page.route("**/agent-network/encrypt", route => route.fulfill({ json: { envelope } }));
  const status = { message_id: envelope.message_id };
  const approvals = [
    { binding: { ...binding, network_id: "other" }, status },
    { binding: { ...binding, recipient_key_id: "other" }, status },
    { binding: { ...binding, effect_digest: "" }, status },
    { binding, status: { message_id: "other" } },
    { binding },
  ];
  await page.route("**/context-assistance/workspace-grant", route => route.fulfill({ json: {
    schema: "guard-cigar-workspace-result.v1", data_role: true, result: approvals.shift() ?? { binding, status },
  } }));
  const receipts = [
    { message_id: "other", state: "expired" },
    { message_id: "other", state: "peer_verified" },
    { state: "peer_verified" },
    { message_id: envelope.message_id, state: "peer_verified" },
  ];
  await page.route("**/agent-network/hooks/effect", route => {
    expect(route.request().postDataJSON()).toEqual({ effect: "Submit", binding });
    return route.fulfill({ json: { review: { decision: "allow" }, dispatch: receipts.shift() } });
  });
  const retry = page.getByRole("button", { name: "Retry approval" });
  const attempts = approvals.length;
  for (let i = 0; i < attempts; i++) {
    await (i === 0 ? send : retry).click();
    await expect(page.getByText(/couldn’t match the approval/)).toBeVisible();
    await expect(note).toHaveValue("Edited check");
    expect(receipts).toHaveLength(4);
  }
  await retry.click();
  for (const remaining of [3, 2, 1]) {
    await expect(page.getByText(/couldn’t match the receipt/)).toBeVisible();
    await expect(page.getByText("Delivery verified")).toHaveCount(0);
    expect(receipts).toHaveLength(remaining);
    await page.getByRole("button", { name: "Resume delivery" }).click();
  }
  await expect(page.getByText("Delivery verified")).toBeVisible();
});

for (const unavailable of [false, true]) test(`an earlier delivery stays separate from the draft when ${unavailable ? "offline" : "verified"}`, async ({ page }) => {
  const { calls, note, binding } = await openDraft(page);
  await page.setViewportSize({ width: 375, height: 812 });
  const earlier = "uaid:aid:earlier";
  let pending = true;
  let stale = true;
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: 1, local_networks: [{ network_id: "team", display_name: "Team", mls_epoch: 3,
      context_recipients: [{ key_id: "peer", uaid: "uaid:aid:peer" }],
      pending_context_sends: pending ? [{ message_id: "previous", state: unavailable ? "approved" : "accepted",
        can_cancel: unavailable && stale, recipient_uaid: earlier, binding }] : [] }],
  } }));
  await page.route("**/v1/agent-network/hooks/effect", route => {
    expect(route.request().postDataJSON()).toEqual({ effect: "Submit", binding });
    if (unavailable) {
      stale = false;
      return route.fulfill({ status: 503, json: {} });
    }
    if (stale) {
      stale = false;
      return route.fulfill({ json: { review: { decision: "allow" }, dispatch: { message_id: "draft", state: "peer_verified" } } });
    }
    pending = false;
    return route.fulfill({ json: { review: { decision: "allow" }, dispatch: { message_id: "previous", state: "peer_verified" } } });
  });
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  const action = unavailable ? "Resume delivery" : "Check delivery";
  if (unavailable) await expect(page.getByRole("button", { name: "Cancel send" })).toBeVisible();
  await page.getByRole("button", { name: action }).press("Enter");
  if (unavailable) await expect(page.getByText(/couldn’t confirm the send/)).toBeVisible();
  else {
    await expect(page.getByText(/couldn’t match the receipt/)).toBeVisible();
    await expect(page.getByText("Delivery verified")).toHaveCount(0);
    await page.getByRole("button", { name: action }).press("Enter");
  }
  const receipt = page.getByRole("status").filter({ hasText: unavailable ? "Waiting for send confirmation" : "Delivery verified" });
  await expect(receipt).toContainText(earlier);
  await expect(page.getByRole("button", { name: "Cancel send" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Delivery details" })).toBeFocused();
  await expect(receipt).not.toContainText("uaid:aid:peer");
  let refreshes = 0;
  if (unavailable) await page.route("**/v1/agent-network/status", route => {
    refreshes++;
    return route.fulfill({ status: 503, json: {} });
  });
  await page.getByRole("button", { name: "Back to draft" }).click();
  await expect(page.getByRole("heading", { name: "Share a context note" })).toBeFocused();
  if (unavailable) await expect(page.getByRole("list", { name: "Pending context sends" })).toContainText(earlier);
  await expect(note).toHaveValue("Edited check");
  await expect(page.getByRole("combobox", { name: "Recipient" })).toHaveValue("peer");
  if (unavailable) {
    // The route covers the click itself. Also catch a deferred refresh after the draft renders.
    await expect(page.waitForRequest("**/v1/agent-network/status", { timeout: 500 }))
      .rejects.toBeInstanceOf(errors.TimeoutError);
    expect(refreshes).toBe(0);
  }
  expect(calls).toEqual([]);
});

async function checkDelivery(page: Page, outcome: "acknowledged" | "peer_verified") {
  const { calls, note, send } = await openDraft(page, outcome);
  await send.click();
  await expect(page.getByText(/Cluster keys changed/)).toBeVisible();
  expect(calls).toEqual(["encrypt"]);
  await send.click();
  await expect(page.getByText(/Enter your current approval credentials/)).toBeVisible();
  await expect(page.getByText("private-approval-canary")).toHaveCount(0);
  await page.getByRole("button", { name: "Retry approval" }).click();
  await expect(page.getByText(/Guard is busy/)).toBeVisible();
  await expect(page.getByText("private-conflict-canary")).toHaveCount(0);
  await expect(note).toHaveValue("Edited check");
  expect(calls).toEqual(["encrypt", "encrypt", "refused", "busy"]);
  await page.getByRole("button", { name: "Retry approval" }).click();
  await expect(page.getByText(/Check pending sends before you retry/)).toBeVisible();
  await expect(page.getByText("private-timeout-canary")).toHaveCount(0);
  await expect(note).toHaveValue("Edited check");
  expect(calls).toEqual(["encrypt", "encrypt", "refused", "busy", "timeout"]);
  await page.getByRole("button", { name: "Retry approval" }).click();
  await expect(page.getByText(/couldn’t confirm the send/)).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: "Waiting for send confirmation" })).toContainText("uaid:aid:peer");
  await expect(page.getByText(/Delivery deadline/)).toBeVisible();
  await expect(page.getByText("private-relay-canary")).toHaveCount(0);
  const another = page.getByRole("button", { name: "Write another note" });
  await expect(another).toHaveCount(0);
  const check = page.getByRole("button", { name: "Resume delivery" });
  await check.click();
  await expect(page.getByRole("alert").filter({ hasText: "Wait a minute" })).toBeVisible();
  await expect(page.getByText("private-limit-canary")).toHaveCount(0);
  await expect(page.getByRole("list", { name: "Delivery progress" })).toHaveCount(0);
  await check.click();
  await expect(page.getByText(/hasn’t confirmed this send/)).toBeVisible();
  await expect(page.getByText(/Delivery deadline/)).toBeVisible();
  await expect(send).toHaveCount(0);
  await check.click();
  await expect(page.getByText("Sent · waiting for the device")).toBeVisible();
  await expect(page.getByText(/Delivery deadline/)).toBeVisible();
  const device = page.getByRole("list", { name: "Delivery progress" }).getByRole("listitem").last();
  await expect(device).toHaveText("Received on device unverified");
  let hold!: (route: Route) => void;
  const pending = new Promise<Route>(resolve => { hold = resolve; });
  await page.route("**/v1/agent-network/hooks/effect", hold);
  await page.getByRole("button", { name: "Check delivery" }).click();
  const route = await pending;
  const verified = outcome === "peer_verified";
  const context = page.getByRole("navigation", { name: "Cluster sections" }).getByRole("button", { name: "Context" });
  await expect(another).toBeDisabled();
  if (verified) await context.focus();
  await route.fallback();
  await expect(device).toHaveText(verified ? "Received on device confirmed" : "Received on device unverified");
  await expect(verified ? context : page.getByRole("heading", { name: "Delivery details" })).toBeFocused();
  await expect(page.getByText(verified ? "Delivery verified" : "Device receipt unverified")).toBeVisible();
  await expect(page.getByText(verified ? /signed a receipt for this message/ : /could not verify a receipt/)).toBeVisible();
  await expect(page.getByText(/Guard cannot tell whether the app opened/)).toBeVisible();
  await expect(page.getByText(/Delivery deadline/)).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Check delivery" })).toHaveCount(0);
  await another.click();
  await expect(note).toHaveValue("");
  expect(calls).toEqual(["encrypt", "encrypt", "refused", "busy", "timeout", "approve", "unavailable", "limited", "unknown", "accepted", outcome]);
}
