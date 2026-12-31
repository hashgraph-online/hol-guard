import { expect, test } from "@playwright/test";
import { openNetwork, openSection } from "./network-enrollment-fixtures";

const scope = "a".repeat(64);
const account = { account_suffix: "11223344", workspace_suffix: "55667788" };
const profile = { id: "c0818314-058f-42bc-a327-dc2341debffe", name: "River", isDefault: true, thisDevice: true };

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
  await openSection(page, "Agents");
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
  await openSection(page, "Agents");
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
  await openSection(page, "Agents");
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
  await expect(add).toBeDisabled();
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

test("keyboard review identifies the exact request and linked computer", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  await openNetwork(page, "manual");
  const expiresAt = new Date(Date.now() + 240000).toISOString();
  const requests = ["aaaa0000-1234-4555-a666-778899001122", "bbbb1111-5678-4555-a666-778899001122"];
  const devices = ["cccc2222-9012-4555-a666-778899001122", "dddd3333-3456-4555-a666-778899001122"];
  const writes: string[] = [];
  await page.route("**/broker/pair", route => {
    const input = route.request().postDataJSON();
    const reply = (body: object) => route.fulfill({ json: { scope: "a".repeat(64),
      account: { account_suffix: "11223344", workspace_suffix: "55667788" }, ...body } });
    if (input.action === "list") return reply({ profiles: [profile] });
    if (input.action === "review_devices") return reply({
      devices: [{ id: profile.id, current: true }, ...devices.filter(id => !writes.includes(id)).map(id => ({ id, current: false }))],
      pending: requests.filter(id => !writes.includes(id)).map(requestId => ({ requestId, expiresAt })),
    });
    expect(input.profile_id).toBe(profile.id);
    expect(input.action).toBe(writes.length ? "remove_device" : "approve_device");
    writes.push(input.request_id ?? input.device_id);
    return reply({ updated: true });
  });
  await openSection(page, "Agents");
  const panel = page.getByRole("region", { name: "Device profiles" });
  const button = (name: string) => panel.getByRole("button", { name, exact: true });
  await button("Set up or manage profiles").press("Enter");
  await button("Devices for River").press("Enter");
  await panel.getByRole("checkbox", { name: "The codes match for River, BBBB 1111 5678" }).press("Space");
  await expect(button("Allow device for River, AAAA 0000 1234")).toBeDisabled();
  await expect(button("Deny for River, AAAA 0000 1234")).toBeEnabled();
  await button("Allow device for River, BBBB 1111 5678").press("Enter");
  const unlink = button("Unlink device for River, DDDD 3333 3456");
  await expect(button("Allow device for River, BBBB 1111 5678")).toHaveCount(0);
  await expect(unlink).toBeEnabled();
  await expect(panel.getByRole("heading", { name: "Linked devices" })).toBeFocused();
  await unlink.press("Enter");
  const confirm = button("Confirm unlink for River, DDDD 3333 3456");
  await expect(button("Cancel for River, DDDD 3333 3456")).toBeFocused();
  await expect(confirm).toHaveAccessibleDescription(/Cluster access will remain active/);
  await button("Cancel for River, DDDD 3333 3456").press("Enter");
  await expect(unlink).toBeFocused();
  expect(writes).toEqual([requests[1]]);
  await unlink.press("Enter");
  await page.keyboard.press("Tab");
  await expect(confirm).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(confirm).toHaveCount(0);
  await expect(button("Unlink device for River, CCCC 2222 9012")).toBeEnabled();
  await expect(panel.getByRole("heading", { name: "Linked devices" })).toBeFocused();
  expect(writes).toEqual([requests[1], devices[1]]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
  requests.push("aaaa0000-1234-4777-8888-990011223344");
  await button("Refresh devices").press("Enter");
  await expect(panel.getByRole("alert")).toContainText("Couldn’t confirm access");
  await expect(panel.getByRole("checkbox")).toHaveCount(0);
  await expect(panel.getByRole("button", { name: /^Allow device/ })).toHaveCount(0);
  expect(writes).toEqual([requests[1], devices[1]]);
});
