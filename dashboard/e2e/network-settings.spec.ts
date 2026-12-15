import { Buffer } from "node:buffer";
import { expect, test } from "@playwright/test";
import { openEnabledNetworks, settingsFixture } from "./network-settings-fixture";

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

for (const eligible of [false, true]) {
  test(`disabled direct entry skips Network scripts and requests (eligible=${eligible})`, async ({ page }) => {
    await settingsFixture(page, eligible);
    const requests: string[] = [];
    page.on("request", request => {
      const path = new URL(request.url()).pathname;
      if (path.includes("/v1/agent-network/") || path.includes("network-workspace-")) requests.push(path);
    });
    const target = new URL(page.url());
    target.pathname = "/networks/new";
    target.searchParams.delete("section");
    await page.goto(target.href);
    await expect(page.getByText(eligible ? "Enable Agent Networks in Settings" : "Networks are unavailable in this build")).toBeVisible();
    expect(requests).toEqual([]);
  });
}

test("Network sections reflow at double text size on narrow screens", async ({ page }) => {
  await openEnabledNetworks(page);
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: 1, local_networks: [
      { network_id: "alpha", display_name: "Design", can_invite: false, mls_epoch: 3 },
    ],
  } }));
  await page.getByText("Browse Networks", { exact: true }).click();
  await page.addStyleTag({ content: 'nav[aria-label="Network sections"] button { font-size: 28px !important; }' });
  const tabs = page.getByRole("navigation", { name: "Network sections" }).getByRole("button");
  for (const count of [6, 4]) {
    if (count === 4) await page.getByRole("button", { name: "Design", exact: true }).click();
    await expect(tabs).toHaveCount(count);
    for (const width of [320, 375]) {
      await page.setViewportSize({ width, height: 812 });
      await expect.poll(() => tabs.evaluateAll(items => items.filter(item =>
        item.scrollWidth > item.clientWidth || item.getBoundingClientRect().right > innerWidth
      ).map(item => item.textContent))).toEqual([]);
    }
  }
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
    if (mobile) {
      // A keyboard shortcut may move focus as soon as the drawer mounts.
      await page.evaluate(() => {
        const observer = new MutationObserver(() => {
          const target = document.querySelector<HTMLElement>('[data-navigation-item="networks"][data-navigation-variant="drawer"]');
          if (!target) return;
          observer.disconnect();
          target.focus();
        });
        observer.observe(document.body, { childList: true, subtree: true });
      });
      await menu.click();
      await page.evaluate(() => new Promise<void>(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    }
    const entry = page.locator(`[data-navigation-item="networks"][data-navigation-variant="${mobile ? "drawer" : "sidebar"}"]`);
    if (mobile) await expect(entry).toBeFocused();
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
    await expect(page.getByRole("heading", { name: "Who do you want to work with?" })).toBeVisible();
    await expect(page).toHaveURL(/\/networks(\?|$)/);
    await expect(scope.getByText("Browse Networks")).toHaveAttribute("aria-current", "location");
    await expect(page.getByRole("button", { name: "Join a Network", exact: true })).toBeInViewport({ ratio: 1 });
    await expect.poll(() => remote.map(url => new URL(url).pathname)).toEqual(["/v1/agent-network/status"]);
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
    const create = page.getByRole("button", { name: "Create a Network", exact: true });
    await expect(create).toBeInViewport({ ratio: 1 });
    await create.press("Enter");
    await expect(page).toHaveURL(/\/networks\/new(\?|$)/);
    await expect(page.getByRole("navigation", { name: "Network sections" })).toHaveCount(0);
    const name = page.getByLabel("Network name", { exact: true });
    await expect(name).toBeFocused();
    await expect(name).toHaveAccessibleDescription(/Only this device will be connected/);
    if (mobile) {
      // On a 375 × 667 screen the software keyboard and accessory bar start at y=363.
      const submit = page.getByRole("button", { name: "Create Network", exact: true });
      await expect.poll(() => submit.evaluate(button => button.getBoundingClientRect().bottom)).toBeLessThanOrEqual(363);
    }
    await expect(page.getByRole("button", { name: "Create Network", exact: true })).toBeDisabled();
    await name.fill("Research team");
    await page.getByRole("button", { name: "Join a Network", exact: true }).click();
    await expect(page).toHaveURL(/\/networks\/join(\?|$)/);
    await expect(page.getByRole("navigation", { name: "Network sections" })).toHaveCount(0);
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

test("a focus read cannot restore a revoked agent or report a failed read as empty", async ({ page }) => {
  await openEnabledNetworks(page);
  await page.getByText("Browse Networks", { exact: true }).click();
  let releaseWrite!: () => void;
  const writing = new Promise<void>(resolve => { releaseWrite = resolve; });
  let releaseRead!: () => void;
  const reading = new Promise<void>(resolve => { releaseRead = resolve; });
  let reads = 0;
  let revoked = false;
  await page.route("**/v1/agent-network/agents/agent-0/revoke", async route => {
    await writing;
    revoked = true;
    await route.fulfill({ json: { agent_id: "agent-0", state: "revoked" } });
  });
  await page.route("**/v1/agent-network/agents", async route => {
    const state = revoked ? "revoked" : "paired";
    if (++reads === 3) await reading;
    await route.fulfill({ json: { items: [{ agent_id: "agent-0", display_name: "Planner", state }] } });
  });
  await page.getByRole("navigation", { name: "Network sections" }).getByRole("button", { name: "Agents" }).click();
  const revoke = page.getByRole("button", { name: "Revoke" });
  await page.route("**/v1/agent-network/agents/agent-0/pause", route => route.abort());
  await page.getByRole("button", { name: "Pause" }).click();
  const updateError = page.getByText(/Guard could not confirm the update/);
  await expect(updateError).toBeVisible();
  await expect(revoke).toBeVisible();
  const submitted = page.waitForRequest("**/v1/agent-network/agents/agent-0/revoke");
  await revoke.click();
  await submitted;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect.poll(() => reads).toBe(3);
  await expect(page.getByText("Loading registered runtimes…")).toBeVisible();
  releaseWrite();
  await expect(page.getByText("revoked", { exact: true })).toBeVisible();
  await expect(updateError).toHaveCount(0);
  const received = page.waitForResponse("**/v1/agent-network/agents");
  releaseRead();
  await received;
  await expect(revoke).toHaveCount(0);
  await page.route("**/v1/agent-network/agents", route => route.abort());
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByText("Guard could not read the live agent roster.")).toBeVisible();
  await expect(page.getByText("No runtimes are registered on this device.")).toHaveCount(0);
});

test("work requests send only bounded terms through the approved context hook", async ({ page }) => {
  await openEnabledNetworks(page);
  const digest = "d".repeat(64);
  const binding = { effect_digest: digest };
  const envelope = { network_id: "alpha", epoch: 3, recipient_key_id: "peer-a", ciphertext: "sealed", expires_at: "" };
  const actions: string[] = [];
  let stale = true;
  let expireDuringApproval = true;
  let full = false;
  let epoch = 1;
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: 1, local_networks: [{ network_id: "alpha", display_name: "Design", mls_epoch: epoch,
      mls_epoch_update_required: full,
      context_recipients: [{ key_id: "peer-a", uaid: epoch === 1 ? "uaid:aid:original" : "uaid:aid:design" },
        { key_id: "peer-" + epoch, uaid: full ? "uaid:aid:window-full" : "uaid:aid:new-" + epoch }] }],
  } }));
  await page.route("**/v1/agent-network/context/proposals", route => route.fulfill({ json: { items: [] } }));
  await page.route("**/v1/context-assistance/workspace*", async route => {
    const input = route.request().postDataJSON().input;
    if (input.action !== "list") {
      expect(input).toEqual({ action: "approve_network_context_send", scope_id: "scope", recipient_uaid: "uaid:aid:design", envelope });
      actions.push("approve");
      if (expireDuringApproval) await page.clock.setFixedTime(new Date(envelope.expires_at));
      else if (!full) return route.fulfill({ status: 503, json: { error: "busy" } });
    }
    return route.fulfill({ json: { schema: "guard-cigar-workspace-result.v1", data_role: true,
      result: input.action === "list" ? { scopes: [{ scope_id: "scope", app: "dashboard", workspace: "Design project",
        revoked: false, retained_contexts: 0, policy_revision: digest, sources: [] }] } : { binding } } });
  });
  await page.route("**/v1/agent-network/encrypt", route => {
    const draft = route.request().postDataJSON().context_documents;
    expect(draft.disclosure_class).toBe("work-request-v1");
    expect(draft.recipient_key_id).toBe("peer-a");
    expect(draft.package_id).toMatch(/^[a-f0-9]{32}$/);
    expect(JSON.parse(draft.documents[0].text)).toEqual({ epoch: 3, request: {
      schema_version: "guard-agent-network-work/v1", mode: "plan", work_id: draft.package_id,
      capability_pack_digest: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
      cancellation_digest: expect.stringMatching(/^[a-f0-9]{64}$/), deadline_at: draft.expires_at, budget_units: 25,
    } });
    actions.push("encrypt");
    envelope.expires_at = draft.expires_at;
    return route.fulfill({ json: { envelope: stale ? { ...envelope, epoch: 4 } : envelope } });
  });
  await page.route("**/v1/agent-network/hooks/effect", route => {
    expect(route.request().postDataJSON()).toEqual({ effect: "Submit", binding });
    actions.push("submit");
    return route.fulfill({ json: { review: { decision: "allow" }, dispatch: { state: "accepted" } } });
  });
  await page.getByText("Browse Networks", { exact: true }).click();
  await page.getByRole("list", { name: "Local Networks" }).getByRole("button", { name: "Design" }).click();
  await page.setViewportSize({ width: 375, height: 812 });
  await page.getByRole("navigation", { name: "Network sections" }).getByRole("button", { name: "Context" }).click();
  await page.getByRole("combobox", { name: "Recipient" }).selectOption("peer-a");
  await page.getByRole("combobox", { name: "CIGAR project" }).selectOption("scope");
  const refresh = async (next: number) => {
    epoch = next;
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(page.getByRole("option", { name: "uaid:aid:new-" + next })).toBeAttached();
  };
  const note = page.getByRole("textbox", { name: /^Context/ });
  await note.fill("Keep this private draft");
  await refresh(2);
  const recipient = page.getByRole("combobox", { name: "Recipient" });
  await expect(recipient).toHaveValue("");
  await expect(page.getByText(/Recipient changed/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve and send" })).toBeDisabled();
  await recipient.selectOption("peer-a");
  await expect(note).toHaveValue("Keep this private draft");
  await page.getByRole("combobox", { name: "Send" }).selectOption("plan");
  await page.getByLabel("Capability pack", { exact: true }).setInputFiles({
    name: "oversized.md", mimeType: "text/markdown", buffer: Buffer.alloc(256 * 1024 + 1, "a"),
  });
  await expect(page.getByText(/up to 256 KiB/)).toBeVisible();
  await page.getByLabel("Capability pack", { exact: true }).setInputFiles({
    name: "private-pack", mimeType: "application/octet-stream", buffer: Buffer.from("abc"),
  });
  const send = page.getByRole("button", { name: "Approve and send" });
  await page.getByLabel("Runtime limit (seconds)").fill("86401");
  await expect(send).toBeDisabled();
  await page.getByLabel("Runtime limit (seconds)").fill("25");
  await expect(send).toBeEnabled();
  await refresh(3);
  await expect(page.getByLabel("Runtime limit (seconds)")).toHaveValue("25");
  await expect(send).toBeEnabled();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
  await send.press("Enter");
  await expect(page.getByText(/Network keys changed/)).toBeVisible();
  expect(actions).toEqual(["encrypt"]);
  stale = false;
  await send.press("Enter");
  await expect(page.getByText(/expired during approval/)).toBeVisible();
  expect(actions).toEqual(["encrypt", "encrypt", "approve"]);
  expireDuringApproval = false;
  await send.press("Enter");
  const retry = page.getByRole("button", { name: "Retry approval" });
  await expect(retry).toBeEnabled();
  full = true;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByRole("option", { name: "uaid:aid:window-full" })).toBeAttached();
  await expect(retry).toBeEnabled();
  await retry.press("Enter");
  await expect(page.getByText("Accepted by the relay")).toBeVisible();
  expect(actions).toEqual(["encrypt", "encrypt", "approve", "encrypt", "approve", "approve", "submit"]);
});

for (const rotate of [true, false]) test(`work offers ${rotate ? "reject an old epoch" : "queue after a matching preview"} without launching`, async ({ page }) => {
  await openEnabledNetworks(page);
  const id = "1".repeat(32);
  const source = { network_id: "alpha", sender_key_id: "peer-a" };
  const ciphertext_digest = "b".repeat(64);
  let replaced = true;
  const deadline = new Date(Date.now() + 600_000).toISOString();
  const digest = "d".repeat(64);
  await page.route("**/v1/agent-network/agents", route => route.fulfill({ json: { items: [], recovery_required: false } }));
  const writes: unknown[] = [];
  let changed = true, admitted = false, epoch = 3;
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: 1, local_networks: [{ network_id: "alpha", display_name: "Design", mls_epoch: epoch }],
  } }));
  await page.route("**/v1/agent-network/context/proposals", route => route.fulfill({ json: { items: [{
    package: { package_id: id, revision: 1, source_digest: digest, disclosure_class: "work-request-v1", expires_at: deadline },
    verified_source: { ...source, ciphertext_digest }, state: admitted ? "admitted" : "quarantined", contains_local_evidence: !admitted,
  }] } }));
  await page.route("**/v1/agent-network/context/proposals/*/preview", route => epoch !== 3
    ? route.fulfill({ status: 409, json: { error: "work_request_unavailable" } }) : route.fulfill({ json: {
    package_id: id, ciphertext_digest: replaced ? "c".repeat(64) : ciphertext_digest, documents: [], work: { ...source, source_digest: changed ? "e".repeat(64) : digest,
      mode: "plan", budget_units: 20, deadline_at: deadline, capability_pack_digest: "a".repeat(64) },
  } }));
  await page.route("**/v1/context-assistance/workspace*", route => {
    const input = route.request().postDataJSON().input;
    if (input.action === "admit_network_context" && input.package_id === id) admitted = true;
    if (input.action !== "list") writes.push(input);
    return route.fulfill({ json: { schema: "guard-cigar-workspace-result.v1", data_role: true,
      result: input.action === "list" ? { scopes: [{ scope_id: "scope", app: "dashboard", workspace: "Design project",
        revoked: false, retained_contexts: 0, policy_revision: digest, sources: [], network_context_admission: true,
        network_context_workspace_id: "local" }] } : { package_id: id, state: "admitted" } } });
  });
  page.on("request", request => {
    if (request.method() === "POST" && /\/v1\/(swarm|agent-network\/work)/.test(request.url())) writes.push(request.url());
  });
  await page.getByText("Browse Networks", { exact: true }).click();
  await page.getByRole("list", { name: "Local Networks" }).getByRole("button", { name: "Design" }).click();
  await page.setViewportSize({ width: 375, height: 812 });
  await page.getByRole("navigation", { name: "Network sections" }).getByRole("button", { name: "Context" }).click();
  await page.getByLabel("CIGAR project", { exact: true }).selectOption("scope");
  const admit = page.getByRole("button", { name: "Add to Work for review" });
  await expect(admit).toBeDisabled();
  const review = page.getByRole("button", { name: "Review request" });
  await review.click();
  await expect(page.getByText(/This package changed/)).toBeVisible();
  await expect(admit).toBeDisabled();
  replaced = false;
  await review.click();
  await expect(page.getByText(/This work request changed/)).toBeVisible();
  await expect(admit).toBeDisabled();
  changed = false;
  await review.press("Enter");
  await expect(page.getByText("From peer-a")).toBeVisible();
  await expect(page.getByText("Plan only · Up to 20 s")).toBeVisible();
  if (rotate) {
    epoch++;
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(page.getByText(/Review the request again/)).toBeVisible();
    await review.press("Enter");
    await expect(page.getByText(/no longer available to preview/)).toBeVisible();
    await expect(admit).toBeDisabled();
    expect(writes).toEqual([]);
    return;
  }
  await admit.press("Enter");
  await expect(page.getByText(/Open Work to check/)).toBeVisible();
  await page.route("**/v1/agent-network/work", route => route.fulfill({ json: { items: ["alpha", "beta"].map(network_id => ({
    work_id: "peer-" + network_id, state: "awaiting_approval", mode: "plan", budget_units: 20, deadline_at: deadline,
    origin: { network_id, sender_key_id: "sender-" + network_id, epoch: 3, package_id: id },
  })) } }));
  await page.getByRole("navigation", { name: "Network sections" }).getByRole("button", { name: "Work", exact: true }).click();
  await expect(page.getByText("From sender-alpha")).toBeVisible();
  await expect(page.getByText("From sender-beta")).toHaveCount(0);
  await expect(page.getByText("Awaiting approval", { exact: true })).toBeVisible();
  expect(writes).toEqual([{ action: "admit_network_context", scope_id: "scope", package_id: id, ciphertext_digest }]);
});

test("Network Swarm isolates memberships and clears unavailable peers", async ({ page }) => {
  await openEnabledNetworks(page);
  let offline = false;
  const writes: string[] = [];
  page.on("request", request => {
    if (request.method() !== "GET" && /\/v1\/(swarm|agent-network)/.test(request.url())) writes.push(request.url());
  });
  let membership: "online" | "offline" | "recover" = "online";
  await page.route("**/v1/agent-network/status", route => membership === "offline" ? route.abort() : route.fulfill({ json: {
    enabled: true, networks: 2, recovery_required: membership === "recover",
    local_networks: ["alpha", "beta"].map(network_id => ({
      network_id, display_name: "Design", can_invite: false, mls_epoch: 3, mls_epoch_update_required: network_id === "beta",
    })),
  } }));
  await page.route("**/v1/agent-network/agents", route => offline ? route.abort() : route.fulfill({ json: {
    items: ["alpha", "beta", "alpha"].map((network_id, i) => ({
      network_id, agent_id: "agent-" + i, display_name: "Planner", provider: "api", fingerprint_prefix: "key-" + i,
      state: i === 2 ? "revoked" : "paired", capability_state: "verified",
    })),
  } }));
  await page.getByText("Browse Networks", { exact: true }).click();
  const choose = (id: string) => page.getByRole("list", { name: "Local Networks" }).getByRole("listitem")
    .filter({ hasText: id }).getByRole("button", { name: "Design" }).click();
  const groups = page.getByRole("list", { name: "Local Networks" });
  await expect(groups.getByRole("listitem").filter({ hasText: "alpha" })).toContainText("Local key epoch 3");
  await expect(page.getByRole("heading", { name: "Who do you want to work with?" })).toHaveCount(0);
  await expect(groups.getByRole("listitem").filter({ hasText: "beta" })).toContainText("Keys need an update");
  membership = "offline";
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByText("Guard could not refresh local Networks.")).toBeVisible();
  await expect(groups).toHaveCount(0);
  membership = "recover";
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByText("Recover the local keys before opening a Network.")).toBeVisible();
  await expect(groups).toHaveCount(0);
  membership = "online";
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await choose("alpha");
  const swarm = page.getByRole("region", { name: "Network Swarm" });
  await expect(swarm).toContainText("agent-0");
  await expect(swarm).not.toContainText(/agent-[12]/);
  await page.getByRole("button", { name: "All Networks" }).click();
  await choose("beta");
  await expect(swarm).toContainText("agent-1");
  await expect(swarm).not.toContainText(/agent-[02]/);
  await expect(swarm).toContainText("Keys need an update");
  await expect(swarm.getByRole("button")).toHaveCount(0);
  offline = true;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(swarm).toContainText("Agent records unavailable");
  await expect(swarm).not.toContainText("Planner");
  offline = false;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(swarm).toContainText("agent-1");
  expect(writes).toEqual([]);
  await page.getByRole("button", { name: "All Networks" }).click();
  await page.getByRole("navigation", { name: "Network sections" }).getByRole("button", { name: "Agents" }).click();
  await page.getByRole("button", { name: "Pair manually", exact: true }).click();
  for (const field of ["Agent id", "Display name", "Fingerprint sha256", "Capability digest", "Public key"]) {
    await page.getByRole("textbox", { name: field, exact: true }).first().fill("a".repeat(64));
  }
  const submit = page.getByRole("button", { name: "Register securely" });
  await expect(submit).toBeDisabled();
  await page.getByRole("combobox", { name: "Destination Network" }).selectOption({ label: "Design · alpha" });
  const registration = page.waitForRequest(req => req.url().endsWith("/v1/agent-network/agents") && req.method() === "POST");
  await submit.click();
  expect((await registration).postDataJSON().network_id).toBe("alpha");
});

for (const viaDevice of [false, true]) {
test(`a completed join refreshes All Networks after ${viaDevice ? "a visit to This device" : "leaving the form"}`, async ({ page }) => {
  await openEnabledNetworks(page);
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
    await route.fulfill({ json: { network_id: "team", state: "joined" } });
  });
  await page.getByText("Browse Networks", { exact: true }).click();
  await page.getByRole("button", { name: "Join a Network", exact: true }).click();
  await page.getByRole("button", { name: "I already have an invite" }).click();
  await page.getByText("Paste text instead").click();
  await page.getByRole("textbox", { name: "Invite from the owner" }).fill(JSON.stringify({
    network_id: "team", display_name: "New team", invite_id: "invite",
    expires_at: "2099-01-01T00:00:00Z", owner_public_key: "fixture",
    owner_fingerprint_sha256: "a".repeat(64), signature: "fixture",
    mls_welcome: "welcome", mls_ratchet_tree: "tree", mls_material_signature: "test",
  }));
  await page.getByLabel("The full owner fingerprint matches.").check();
  if (!viaDevice) {
    await page.route("**/v1/agent-network/status", route => route.abort(), { times: 1 });
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(page.getByText("Guard could not refresh local Networks.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Join verified Network", exact: true })).toHaveCount(0);
    await page.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(page.getByLabel("The full owner fingerprint matches.")).toBeChecked();
  }
  const pending = page.waitForRequest("**/v1/agent-network/join");
  await page.getByRole("button", { name: "Join verified Network", exact: true }).click();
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
