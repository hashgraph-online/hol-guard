import { expect, test } from "@playwright/test";
import { openNetwork } from "./network-enrollment-fixtures";

test("keyboard review identifies the exact request and linked computer", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  await openNetwork(page, "manual");
  const profile = { id: "c0818314-058f-42bc-a327-dc2341debffe", name: "River", isDefault: true, thisDevice: true };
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
  await expect(confirm).toHaveAccessibleDescription(/Network access will remain active/);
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
