import { expect, test } from "@playwright/test";
import { openNetwork, intent_id, selection, runtimeId, uaid, storageKey } from "./network-enrollment-fixtures";

test("Swarm opens the scoped picker and a change of focus invalidates the selection", async ({ page }) => {
  const { calls } = await openNetwork(page, "manual");
  let reads = 0;
  await page.route("**/broker/register", route => {
    expect(route.request().postDataJSON()).toEqual({ list_owned: true, offset: 0 });
    return route.fulfill({ json: { agents: reads++ ? [] : [{ name: "Research", uaid }], more: false } });
  });
  await page.goto("/networks/alpha?guardDaemon=http://127.0.0.1:4175");
  await page.getByRole("button", { name: "Add an agent" }).click();
  await expect(page.getByRole("heading", { name: "Register an agent with Broker" })).toBeFocused();
  await expect(page.getByLabel("Network for registration")).toBeDisabled();
  await page.getByLabel(/Link an existing agent/).check();
  await page.getByRole("combobox", { name: "Registered agent" }).selectOption({ label: "Research" });
  await page.evaluate(() => window.dispatchEvent(new Event("blur")));
  await expect(page.getByLabel("Agent name", { exact: true })).toHaveCount(0);
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByText(/No registered agents found/)).toBeVisible();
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
  const panel = page.getByRole("region", { name: "Register an agent with Broker" });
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
    if (route.request().postDataJSON().list_owned) {
      expect(route.request().postDataJSON()).toEqual({ list_owned: true, offset: 0 });
      return route.fulfill({ json: { agents: [{ name: "Research", uaid }], more: false } });
    }
    expect(route.request().postDataJSON()).toEqual({ intent_id, ...link });
    expect(await page.evaluate(key => JSON.parse(sessionStorage.getItem(key)!), storageKey)).toEqual({
      intent_id, display_name: link.display_name, declared_provider: "other", quote_id: null, accepted_fee_credits: 0,
    });
    if (lost) return route.abort();
    return route.fulfill({ json: { intent_id, runtime_id: runtimeId, uaid, registration: "linked" } });
  });
  await page.route("**/broker/intent", route => {
    const body = route.request().postDataJSON();
    if (body.check_link) checks++;
    expect(body).toEqual({ intent_id, quote_id: null, ...(body.check_link ? { check_link: true } : {}) });
    if (!linked) return route.fulfill({ json: { runtime_id: null, confirmed: true, expired: false } });
    return route.fulfill({ json: { runtime_id: runtimeId, confirmed: true, expired: !lost } });
  });
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Register an agent with Broker" });
  await expect(panel.getByLabel("Managed agent")).toHaveValue(selection.agent_ref);
  await expect(panel.getByLabel("Network for registration")).toHaveValue("alpha");
  await panel.getByLabel(/Link an existing agent/).check();
  await panel.getByRole("combobox", { name: "Registered agent" }).selectOption({ label: "Research" });
  await expect(panel.getByLabel("Agent name")).toHaveValue("Research");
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
