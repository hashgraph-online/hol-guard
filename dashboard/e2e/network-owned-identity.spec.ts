import { expect, test } from "@playwright/test";
import { openNetwork, intent_id, selection, runtimeId, uaid, storageKey } from "./network-enrollment-fixtures";

for (const lost of [false, true]) test(`an owned identity recovers after ${lost ? "a lost reply" : "reload"} without a purchase or stored UAID`, async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  const { calls, openTab } = await openNetwork(page, "manual");
  const link = { display_name: "Research", declared_provider: "other", link_existing_uaid: uaid };
  await page.route("**/broker/quote", route => {
    expect(route.request().postDataJSON()).toEqual({ ...selection, ...link });
    return route.fulfill({ json: { intent_id, quote_id: null, registration_fee_credits: 0,
      expires_at: new Date(Date.now() + 60000).toISOString(),
      billing: { account_suffix: "aa11bb22", workspace_suffix: "cc33dd44" } } });
  });
  let linked = !lost;
  let checks = 0;
  await page.route("**/broker/register", async route => {
    expect(route.request().postDataJSON()).toEqual({ intent_id, ...link });
    expect(await page.evaluate(key => JSON.parse(sessionStorage.getItem(key)!), storageKey)).toEqual({
      intent_id, display_name: link.display_name, declared_provider: "other", quote_id: null, accepted_fee_credits: 0,
    });
    if (lost) return route.abort();
    return route.fulfill({ json: { intent_id, runtime_id: runtimeId, uaid, registration: "linked" } });
  }, { times: 1 });
  await page.route("**/broker/intent", route => {
    const body = route.request().postDataJSON();
    if (body.check_link) checks++;
    expect(body).toEqual({ intent_id, quote_id: null, ...(body.check_link ? { check_link: true } : {}) });
    if (!linked) return route.fulfill({ json: { runtime_id: null, confirmed: true, expired: false } });
    return route.fulfill({ json: { runtime_id: runtimeId, confirmed: true, expired: !lost } });
  });
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Register an agent with Broker" });
  await panel.getByLabel("Managed agent").selectOption(selection.agent_ref);
  await panel.getByLabel("Network for registration").selectOption("alpha");
  await panel.getByLabel("Agent name").fill(link.display_name);
  await panel.getByLabel(/Link an existing agent/).check();
  await panel.getByLabel("Existing UAID").fill(uaid);
  await panel.getByRole("button", { name: "Review existing identity" }).click();
  await expect(panel.getByText(/verify ownership/)).toBeVisible();
  await panel.getByRole("button", { name: "Link agent for free" }).click();
  if (lost) await expect(panel.getByRole("alert")).toBeVisible();
  else await expect(panel.getByRole("button", { name: "Connect agent" })).toBeVisible();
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
  await expect(panel.getByText(/Agent connected/)).toBeVisible();
  expect(calls.map(c => c.action)).toEqual(["registration", "pair"]);
  expect(checks).toBe(lost ? 2 : 0);
});
