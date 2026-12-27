import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { expect, test } from "@playwright/test";
import { openEnabledNetworks, settingsFixture } from "./network-settings-fixture";

function file(text: string) {
  return { name: "transfer.txt", mimeType: "text/plain", buffer: Buffer.from(text) };
}

function requestCode(address: string | null = null, key = "fixture_package") {
  return createHash("sha256").update(JSON.stringify(["guard-cluster-request/v1", key, address]))
    .digest("hex").match(/.{4}/g)!.join(" ");
}

test("request creation waits for relay pairing and starts with the connected address", async ({ page }) => {
  await openEnabledNetworks(page);
  const button = (name: string) => page.getByRole("button", { name, exact: true });
  const relay_uaid = "uaid:device";
  const key_package = "fixture_package";
  await page.route("**/agent-network/key-package", route => route.fulfill({ json: { key_package } }));
  let finish!: () => void;
  const pairing = new Promise<void>(resolve => { finish = resolve; });
  await page.route("**/agent-network/connect-relay", async route => {
    await pairing;
    await route.fulfill({ json: { relay_uaid } });
  });
  await page.getByText("Browse Clusters", { exact: true }).click();
  await button("Join a Cluster").click();
  await page.getByText("Set up automatic updates with a pairing code (optional)").click();
  await page.getByLabel("One-time relay pairing code").fill("hol_pair_" + "X".repeat(32));
  await button("Connect relay").click();
  await expect(button("Create join request")).toBeDisabled();
  finish();
  await button("Create join request").click();
  await expect(page.getByTestId("request-code").first()).toHaveText(requestCode(relay_uaid));
  await expect(page.getByText(/Your join request changed/)).toHaveCount(0);
});

test("connecting a relay invalidates the previous join request copy", async ({ page }) => {
  await openEnabledNetworks(page);
  const relay_uaid = "uaid:device";
  const key_package = "fixture_package";
  await page.route("**/agent-network/key-package", route => route.fulfill({ json: { key_package } }));
  await page.route("**/agent-network/connect-relay", route => route.fulfill({ json: { relay_uaid } }));
  await page.context().grantPermissions(["clipboard-write", "clipboard-read"]);
  const button = (name: string) => page.getByRole("button", { name, exact: true });
  await page.getByText("Browse Clusters", { exact: true }).click();
  await button("Join a Cluster").click();
  await button("Create join request").click();
  await button("Copy join request").click();
  const copied = page.getByText("Copied.", { exact: true });
  await expect(copied).toBeVisible();
  await page.getByText("Set up automatic updates with a pairing code (optional)").click();
  await page.getByLabel("One-time relay pairing code").fill("hol_pair_" + "X".repeat(32));
  await button("Connect relay").click();
  await expect(page.getByTestId("request-code").first()).toHaveText(requestCode(relay_uaid));
  await expect(copied).toHaveCount(0);
  await expect(page.getByText(/Your join request changed/)).toBeVisible();
  await button("Copy join request").click();
  await expect(copied).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(JSON.stringify({ key_package, relay_uaid }));
});

test("a rejected Welcome offers a new request without retrying membership", async ({ page }) => {
  await openEnabledNetworks(page);
  let joins = 0;
  await page.route("**/v1/agent-network/join", route => {
    joins++;
    return route.fulfill({ status: 403, json: { error: "network_mls_welcome_invalid", message: "Invite rejected" } });
  });
  await page.route("**/v1/agent-network/key-package", route => route.fulfill({ json: { key_package: "new_request" } }));
  await page.getByText("Browse Clusters", { exact: true }).click();
  const button = (name: string) => page.getByRole("button", { name, exact: true });
  await button("Join a Cluster").click();
  await button("I already have an invite").click();
  await page.getByText("Paste text instead", { exact: true }).click();
  await page.locator("#network-invite").fill(JSON.stringify({
    network_id: "team", display_name: "Team", invite_id: "fixture", owner_public_key: "fixture",
    expires_at: "2099-01-01T00:00:00Z", owner_fingerprint_sha256: "a".repeat(64),
    signature: "test", mls_welcome: "test", mls_ratchet_tree: "tree", mls_material_signature: "test",
  }));
  await page.getByLabel("Every group matches the owner’s code.").check();
  await button("Join verified Cluster").click();
  await expect(page.getByText(/Each request works once/)).toBeVisible();
  await button("Create join request").click();
  await expect(page.locator("#network-join-request")).toHaveValue("new_request");
  await expect(page.locator("#network-invite")).toHaveValue("");
  await expect(button("Join verified Cluster")).toBeDisabled();
  expect(joins).toBe(1);
});

test("local request export, bounded reply, expiration and discard never join implicitly", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  const { toggle, save, networks } = await settingsFixture(page, true);
  await toggle.click();
  await save.click();
  await expect(networks.first()).toBeAttached();
  await page.getByTestId("mobile-more-navigation").click();
  await page.locator('[data-navigation-item="clusters"][data-navigation-variant="drawer"]').press("Enter");
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: { enabled: true, networks: 0 } }));
  await page.route("**/v1/agent-network/key-package", route => route.fulfill({ json: { key_package: "fixture_package" } }));
  const writes: string[] = [];
  page.on("request", request => {
    if (request.url().endsWith("/agent-network/join")) writes.push(request.url());
  });
  await page.getByText("Browse Clusters", { exact: true }).click();
  await page.getByRole("button", { name: "Join a Cluster", exact: true }).click();
  await page.getByRole("button", { name: "Create join request" }).click();
  await expect(page.getByText("Waiting for the owner")).toBeVisible();
  const canReload = () => page.evaluate(() => window.dispatchEvent(new Event("beforeunload", { cancelable: true })));
  expect(await canReload()).toBe(false);
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Save join request" }).click();
  const stream = await (await download).createReadStream();
  let contents = "";
  for await (const chunk of stream) contents += chunk.toString();
  expect(contents).toBe("fixture_package");
  await expect(page.getByTestId("request-code")).toHaveText(requestCode());
  await page.clock.install();
  const input = page.locator('input[type="file"]');
  const invite = file(JSON.stringify({
    network_id: "team", display_name: "Team", invite_id: "fixture", owner_public_key: "fixture",
    expires_at: new Date(Date.now() + 60000).toISOString(), owner_fingerprint_sha256: "a".repeat(64),
    signature: "test", mls_welcome: "test", mls_ratchet_tree: "tree", mls_material_signature: "test",
  }));
  await input.setInputFiles(invite);
  const confirm = page.getByLabel("Every group matches the owner’s code.");
  const join = page.getByRole("button", { name: "Join verified Cluster" });
  await expect(join).toBeDisabled();
  await confirm.check();
  await expect(join).toBeEnabled();
  await input.setInputFiles(file("x".repeat(260 * 1024 + 1)));
  await expect(page.getByText(/Choose a nonempty file/)).toBeVisible();
  await expect(join).toBeDisabled();
  await input.setInputFiles(invite);
  await expect(confirm).not.toBeChecked();
  await confirm.check();
  await page.clock.fastForward(65000);
  await expect(join).toBeDisabled();
  await expect(page.getByText(/This invite has expired/)).toBeVisible();
  await page.getByRole("button", { name: "Stop and discard" }).click();
  await expect(input).toHaveCount(0);
  expect(await canReload()).toBe(true);
  expect(writes).toEqual([]);
});

test("discarding an invite ignores a file read that finishes after reopening", async ({ page }) => {
  await openEnabledNetworks(page);
  await page.getByText("Browse Clusters", { exact: true }).click();
  await page.getByRole("button", { name: "Join a Cluster", exact: true }).click();
  const open = page.getByRole("button", { name: "I already have an invite" });
  const create = page.getByRole("button", { name: "Create join request" });
  await create.focus();
  await page.keyboard.press("Tab");
  await expect(open).toBeFocused();
  await open.press("Enter");
  await expect(page.getByRole("region", { name: "Check the owner’s invite" })).toBeFocused();
  await page.evaluate(() => {
    const read = File.prototype.arrayBuffer;
    File.prototype.arrayBuffer = async function () {
      const data = await read.call(this);
      await new Promise<void>(resolve => window.addEventListener("finish-read", () => resolve(), { once: true }));
      return data;
    };
  });
  await page.locator('input[type="file"]').setInputFiles(file("discarded"));
  await expect(page.getByText("Reading on this device…")).toBeVisible();
  await page.getByRole("button", { name: "Stop and discard" }).click();
  await expect(open).toBeFocused();
  await open.click();
  await page.getByText("Paste text instead").click();
  const input = page.getByRole("textbox", { name: "Invite from the owner" });
  await input.fill("replacement");
  await page.evaluate(() => window.dispatchEvent(new Event("finish-read")));
  await page.evaluate(() => new Promise<void>(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  await expect(input).toHaveValue("replacement");
});

for (const action of ["join", "creation", "creation after returning", "creation on overview", "join outside Clusters", "creation while disabled"]) test(`a lost ${action} reply leads to saved Clusters without resubmitting`, async ({ page }) => {
  const joining = action.startsWith("join");
  let release!: () => void;
  const hold = new Promise<void>(resolve => { release = resolve; });
  await openEnabledNetworks(page);
  let writes = 0;
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: writes, local_networks: writes ? [{ network_id: "team", display_name: "Saved team" }] : [],
  } }));
  const endpoint = `**/v1/agent-network/${joining ? "join" : "networks"}`;
  await page.route(endpoint, async route => {
    await hold;
    writes++;
    return route.abort();
  });
  await page.getByText("Browse Clusters", { exact: true }).click();
  const button = (name: string) => page.getByRole("button", { name, exact: true });
  await button(joining ? "Join a Cluster" : "Create a Cluster").click();
  if (joining) {
    await button("I already have an invite").click();
    await page.locator('input[type="file"]').setInputFiles(file(JSON.stringify({
      network_id: "team", display_name: "Untrusted name", invite_id: "fixture", owner_public_key: "fixture",
      expires_at: "2099-01-01T00:00:00Z", owner_fingerprint_sha256: "a".repeat(64),
      signature: "test", mls_welcome: "test", mls_ratchet_tree: "tree", mls_material_signature: "test",
    })));
    await page.getByLabel("Every group matches the owner’s code.").check();
  } else await page.getByLabel("Cluster name", { exact: true }).fill("Saved team");
  const submit = button(joining ? "Join verified Cluster" : "Create Cluster");
  const pending = page.waitForRequest(endpoint);
  await submit.press("Enter");
  await pending;
  if (action === "creation after returning") {
    await page.goBack();
    await button("Create a Cluster").click();
    await expect(page.getByLabel("Cluster name", { exact: true })).toBeVisible();
  }
  if (action === "creation while disabled") {
    await page.route("**/v1/agent-network/status", route => route.fulfill({ json: { enabled: false } }), { times: 1 });
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(button("Open Experimental features")).toBeVisible();
    const failed = page.waitForEvent("requestfailed", request => request.url().endsWith(endpoint.slice(2)));
    release();
    await failed;
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  } else if (action === "creation on overview" || action === "join outside Clusters") {
    await page.goBack();
    await expect(button("Create a Cluster")).toBeVisible();
    if (joining) {
      await page.goBack();
      await expect(button("Create a Cluster")).toHaveCount(0);
    }
    const failed = page.waitForEvent("requestfailed", request => request.url().endsWith(endpoint.slice(2)));
    release();
    await failed;
    if (joining) await page.goForward();
    else await expect(button("Saved team")).toBeVisible();
    await button(joining ? "Join a Cluster" : "Create a Cluster").click();
  } else release();
  await expect(page.getByText(/Open All Clusters to check/)).toBeVisible();
  await expect(submit).toHaveCount(0);
  await expect(page.getByText(/Cluster saved|Untrusted name/)).toHaveCount(0);
  await button("All Clusters").press("Enter");
  await expect(button("Saved team")).toBeVisible();
  expect(writes).toBe(1);
  if (!joining) {
    await button("Create a Cluster").click();
    await expect(page.getByLabel("Cluster name", { exact: true })).toHaveValue("");
  }
});

test("the same request code reaches both devices and a failed check cannot admit a member", async ({ browser, page }) => {
  const member = await browser.newPage();
  try {
    await openEnabledNetworks(member);
    await member.setViewportSize({ width: 375, height: 812 });
    await member.route("**/v1/agent-network/status", route => route.fulfill({ json: { enabled: true, networks: 0 } }));
    await member.route("**/v1/agent-network/key-package", route => route.fulfill({
      json: { key_package: "fixture_package", relay_uaid: "uaid:first" },
    }));
    await member.getByText("Browse Clusters", { exact: true }).click();
    await member.getByRole("button", { name: "Join a Cluster", exact: true }).click();
    await member.getByRole("button", { name: "Create join request" }).click();
    const request = await member.locator("#network-join-request").inputValue();
    const codes = member.getByTestId("request-code");
    await expect(codes.first()).toHaveText(requestCode("uaid:first"));
    await member.getByText("Share a manual join request").click();
    await expect(member.getByText(/leaves out messaging/)).toBeVisible();
    await expect(codes.last()).toHaveText(requestCode());
    await openEnabledNetworks(page);
    await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
      enabled: true, networks: 1, local_networks: [{ network_id: "team", display_name: "Team", can_invite: true }],
    } }));
    await page.getByText("Browse Clusters", { exact: true }).click();
    await page.getByRole("button", { name: "Team", exact: true }).click();
    await page.getByRole("button", { name: "Review a request" }).click();
    const input = page.locator('input[type="file"]');
    await input.setInputFiles(file(request));
    await expect(page.getByText(/Each send still needs approval/)).toBeVisible();
    await expect(page.getByTestId("request-code")).toHaveText(await codes.first().innerText());
    await page.getByLabel("The full request code matches.").check();
    await page.evaluate(() => { crypto.subtle.digest = async () => { throw new Error("unavailable"); }; });
    await input.setInputFiles(file("another_request"));
    await expect(page.getByText(/adds a member without messaging/)).toBeVisible();
    await expect(page.getByText(/Each send still needs approval/)).toHaveCount(0);
    await expect(page.getByText(/Guard couldn’t check this request/)).toBeVisible();
    await expect(page.getByRole("button", { name: "Approve and create invite" })).toBeDisabled();
    await expect(page.getByTestId("request-code")).toHaveCount(0);
  } finally {
    await member.close();
  }
});

test("checking a queued invite preserves its reply route across a profile mismatch", async ({ browser, page }) => {
  const member = await browser.newPage();
  try {
    await openEnabledNetworks(member);
    const request = { key_package: "fixture_package", relay_uaid: "uaid:first" };
    const replyRoute = { device: "owner", owner: "uaid:second", recipient: request.relay_uaid, signature: "proof" };
    await member.route("**/v1/agent-network/status", route => route.fulfill({ json: {
      enabled: true, networks: 0, enrollment_auth: "cloud_dpop_v1",
    } }));
    await member.route("**/v1/agent-network/key-package", route => route.fulfill({ json: request }));
    let invitation: unknown = null;
    let checks = 0;
    await member.route("**/v1/agent-network/invite-preview", route => {
      expect(route.request().postDataJSON()).toEqual(request);
      checks++;
      if (checks <= 3 || checks === 5) return route.fulfill({ json: { invite: null, more: true } });
      return route.fulfill({ json: { invite: invitation } });
    });
    await member.getByText("Browse Clusters", { exact: true }).click();
    await member.getByRole("button", { name: "Join a Cluster", exact: true }).click();
    await member.getByRole("button", { name: "Create join request" }).click();
    const check = member.getByRole("button", { name: "Check for invite" });
    await check.click();
    const more = member.getByRole("button", { name: "Keep checking" });
    await expect(more).toBeVisible();
    expect(checks).toBe(3);
    await more.click();
    await expect(member.getByText(/No invite yet/)).toBeVisible();
    await openEnabledNetworks(page);
    await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
      enabled: true, networks: 1, local_networks: [{ network_id: "team", display_name: "Team", can_invite: true }],
    } }));
    await page.route("**/v1/agent-network/members", route => {
      expect(route.request().postDataJSON()).toEqual({
        network_id: "team", key_package: request.key_package, confirmed_relay_uaid: request.relay_uaid, deliver_invite: true,
      });
      const invite = {
        network_id: "team", display_name: "Team", invite_id: "test", expires_at: "2099-01-01T00:00:00Z",
        owner_fingerprint_sha256: "d".repeat(64), owner_public_key: "fixture", signature: "signed",
        reply_route: replyRoute,
      };
      invitation = { ...invite, mls_welcome: "hello", mls_ratchet_tree: "tree", mls_material_signature: "material" };
      return route.fulfill({ json: {
        invite, network_id: "team", welcome: "hello", ratchet_tree: "tree", mls_material_signature: "material",
        commit: "existing-only", mls_commit_signature: "update", invite_queued: true, relay_enabled: true,
      } });
    });
    await page.getByText("Browse Clusters", { exact: true }).click();
    await page.getByRole("button", { name: "Team", exact: true }).click();
    await page.getByRole("button", { name: "Review a request" }).click();
    await page.locator('input[type="file"]').setInputFiles(file(await member.locator("#network-join-request").inputValue()));
    await page.getByLabel("Send the encrypted invite", { exact: false }).check();
    const approve = page.getByRole("button", { name: "Approve and send invite" });
    await expect(approve).toBeDisabled();
    await page.getByLabel("The full request code matches.").check();
    await approve.click();
    await expect(page.getByText(/Encrypted invite queued/)).toBeVisible();
    const ownerCode = page.getByText("dddd ".repeat(16).trim(), { exact: true });
    await expect(ownerCode).toBeVisible();
    await check.click();
    await expect(member.getByText(/Unverified Cluster/)).toBeVisible();
    expect(checks).toBe(6);
    const heading = member.getByRole("heading", { name: "Check the owner’s code" });
    await expect(heading).toBeFocused();
    const code = member.locator("code").filter({ hasText: await ownerCode.innerText() });
    const setup = member.getByRole("button", { name: "Set up or manage profiles" });
    for (const width of [320, 375, 1280]) {
      await member.setViewportSize({ width, height: 812 });
      await expect.poll(() => code.evaluate(el => el.clientWidth)).toBeGreaterThanOrEqual(200);
      await expect(code).toBeVisible();
      await expect(setup).toBeVisible();
      expect(await code.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
      expect((await code.boundingBox())!.y).toBeLessThan((await setup.boundingBox())!.y);
    }
    const join = member.getByRole("button", { name: "Join verified Cluster" });
    await expect(join).toBeDisabled();
    await member.route("**/v1/agent-network/join", route => {
      expect(route.request().postDataJSON().reply_route).toEqual(replyRoute);
      return route.fulfill({ status: 409, json: { error: "network_reply_profile_mismatch" } });
    });
    const confirm = member.getByLabel("Every group matches the owner’s code.");
    await member.keyboard.press("Tab");
    await expect(confirm).toBeFocused();
    await member.keyboard.press("Space");
    await join.click();
    await expect(member.getByText(/Reconnect the profile/)).toBeVisible();
    await expect(confirm).not.toBeChecked();
    await expect(join).toBeDisabled();
  } finally {
    await member.close();
  }
});

test("a full relay queue permits a separately verified manual invite", async ({ page }) => {
  await openEnabledNetworks(page);
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: 1, local_networks: [{ network_id: "team", display_name: "Team", can_invite: true }],
  } }));
  const attempts: unknown[] = [];
  await page.route("**/v1/agent-network/members", route => {
    attempts.push(route.request().postDataJSON());
    if (attempts.length === 1) {
      return route.fulfill({ status: 429, json: { error: "network_membership_outbox_full" } });
    }
    return route.fulfill({ json: {
      network_id: "team",
      invite: { network_id: "team", expires_at: "2099-01-01T00:00:00Z", owner_fingerprint_sha256: "d".repeat(64) },
      welcome: "manual", ratchet_tree: "tree", mls_material_signature: "signed",
      commit: "commit", mls_commit_signature: "signed",
    } });
  });
  await page.getByText("Browse Clusters", { exact: true }).click();
  await page.getByRole("button", { name: "Team", exact: true }).click();
  await page.getByRole("button", { name: "Review a request" }).click();
  const request = { key_package: "fixture_package", relay_uaid: "uaid:first" };
  await page.locator('input[type="file"]').setInputFiles(file(JSON.stringify(request)));
  await page.getByLabel("Send the encrypted invite").check();
  const verify = page.getByLabel("The full request code matches.");
  await verify.check();
  await page.getByRole("button", { name: "Approve and send invite" }).click();
  await expect(page.getByText(/The delivery queue is full/)).toBeVisible();
  const manual = page.getByRole("button", { name: "Approve and create invite" });
  await expect(manual).toBeDisabled();
  expect(attempts).toHaveLength(1);
  await verify.check();
  await expect(manual).toBeDisabled();
  await page.getByLabel("Without messaging").check();
  await manual.click();
  await expect(page.getByText(/Send this invite privately/)).toBeVisible();
  expect(attempts[1]).toEqual({ network_id: "team", key_package: request.key_package });
});

test("an uncertain approval cannot be repeated after losing the response", async ({ page }) => {
  await openEnabledNetworks(page);
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: 1, local_networks: [{ network_id: "team", display_name: "Team", can_invite: true }],
  } }));
  let attempts = 0;
  await page.route("**/v1/agent-network/members", route => {
    attempts++;
    expect(route.request().postDataJSON()).toEqual({ network_id: "team", key_package: "fixture_package" });
    return route.abort();
  });
  await page.getByText("Browse Clusters", { exact: true }).click();
  await page.getByRole("button", { name: "Team", exact: true }).click();
  await page.getByRole("button", { name: "Review a request" }).click();
  const input = page.locator('input[type="file"]');
  await input.setInputFiles(file("fixture_package"));
  const approve = page.getByRole("button", { name: "Approve and create invite" });
  await expect(approve).toBeDisabled();
  const check = page.getByLabel("The full request code matches.");
  const code = page.getByTestId("request-code");
  await expect(code).toHaveText(requestCode());
  await check.check();
  for (const [key, address] of [["another_package", "uaid:first"], ["another_package", "uaid:second"]]) {
    await input.setInputFiles(file(JSON.stringify({ relay_uaid: address, key_package: key })));
    await expect(code).toHaveText(requestCode(address, key));
    await expect(check).not.toBeChecked();
    await expect(approve).toBeDisabled();
    await check.check();
  }
  await input.setInputFiles(file("fixture_package"));
  await expect(check).not.toBeChecked();
  await check.check();
  await expect(approve).toBeEnabled();
  expect(attempts).toBe(0);
  await approve.click();
  await expect(page.getByText(/Guard couldn’t confirm whether/)).toBeVisible();
  await expect(approve).toBeDisabled();
  await expect(input).toBeDisabled();
  expect(attempts).toBe(1);
});

test("a prepared reply survives a failed refresh without exporting membership updates", async ({ page }) => {
  await openEnabledNetworks(page);
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: 1, local_networks: [{ network_id: "team", display_name: "Team", can_invite: true }],
  } }));
  const invite = {
    network_id: "team", display_name: "Team", invite_id: "test", expires_at: "2099-01-01T00:00:00Z",
    owner_fingerprint_sha256: "d".repeat(64), owner_public_key: "fixture", signature: "signed",
  };
  await page.route("**/v1/agent-network/members", route => route.fulfill({ json: {
    invite, network_id: "team", welcome: "hello", ratchet_tree: "tree", mls_material_signature: "material",
    commit: "existing-only", mls_commit_signature: "update",
  } }));
  await page.getByText("Browse Clusters", { exact: true }).click();
  await page.getByRole("button", { name: "Team", exact: true }).click();
  await page.getByRole("button", { name: "Review a request" }).click();
  await page.getByText("Paste text instead").click();
  await page.getByRole("textbox", { name: "Member’s join request" }).fill("fixture_package");
  await page.getByLabel("The full request code matches.").check();
  await page.getByRole("button", { name: "Approve and create invite" }).click();
  const save = page.getByRole("button", { name: "Save signed invite" });
  await expect(save).toBeVisible();
  await page.route("**/v1/agent-network/status", route => route.abort(), { times: 1 });
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByText("Guard could not refresh local Clusters.")).toBeVisible();
  await expect(save).toHaveCount(0);
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  const download = page.waitForEvent("download");
  await save.click();
  const stream = await (await download).createReadStream();
  let contents = "";
  for await (const chunk of stream) contents += chunk.toString();
  expect(JSON.parse(contents)).toEqual({
    ...invite, mls_welcome: "hello", mls_ratchet_tree: "tree", mls_material_signature: "material",
  });
});
