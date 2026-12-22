import { expect, test, type Page, type Route } from "@playwright/test";
import { freeStateSnapshot } from "./fixture-states";
import { openNetwork } from "./network-enrollment-fixtures";

async function openInvite(page: Page) {
  await page.clock.install();
  await openNetwork(page);
  let workspace = "first";
  await page.route("**/v1/runtime**", route => route.fulfill({ json: {
    ...freeStateSnapshot, cloud_state: "paired_active", cloud_workspace_id: workspace,
    cloud_user_profile: { display_name: "River", email: "same", avatar_url: "" },
  } }));
  const url = new URL(page.url());
  // Desktop versions already in use still hand off this path.
  url.pathname = "/networks/join";
  await page.goto(url.href);
  const button = (name: string) => page.getByRole("button", { name, exact: true });
  await button("I already have an invite").click();
  await page.getByText("Paste text instead").click();
  await page.getByLabel("Invite from the owner").fill(JSON.stringify({
    network_id: "team", display_name: "Team", invite_id: "fixture", owner_public_key: "fixture",
    expires_at: await page.evaluate(() => new Date(Date.now() + 60000).toISOString()),
    owner_fingerprint_sha256: "a".repeat(64), signature: "test", mls_welcome: "test",
    mls_ratchet_tree: "tree", mls_material_signature: "test",
  }));
  return { button, switchWorkspace: async () => {
    workspace = "second";
    await page.clock.fastForward(12_100);
    await expect(button("I already have an invite")).toBeVisible();
  } };
}

for (const expires of [true, false]) test(`invite actions wait for device setup (expires=${expires})`, async ({ page }) => {
  const { button } = await openInvite(page);
  const reply = { account: { account_suffix: "11223344", workspace_suffix: "55667788" }, scope: "a".repeat(64) };
  let save!: (route: Route) => void;
  const saved = new Promise<Route>(resolve => { save = resolve; });
  await page.route("**/broker/pair", route => route.request().postDataJSON().action === "setup"
    ? save(route) : route.fulfill({ json: { ...reply, profiles: [] } }));
  await button("Set up or manage profiles").click();
  await page.getByLabel("Work name").fill("River");
  const check = page.getByLabel("Every group matches the owner’s code.");
  await check.check();
  await button("Set up this device").click();
  const request = await saved;
  await expect(check).toBeDisabled();
  await expect(check).not.toBeChecked();
  await expect(button("Join verified Cluster")).toBeDisabled();
  await expect(button("Stop and discard")).toBeDisabled();
  await expect(page.getByLabel("Invite from the owner")).toBeDisabled();
  if (expires) {
    await page.clock.fastForward(61_000);
    await expect(page.getByText(/This invite has expired/)).toBeVisible();
  }
  await request.fulfill({ json: { ...reply, profiles: [
    { id: "c0818314-058f-42bc-a327-dc2341debffe", name: "River", isDefault: true, thisDevice: true },
  ] } });
  await expect(page.getByText(/Device connected/)).toBeVisible();
  await expect(button("Stop and discard")).toBeEnabled();
  await expect(page.getByLabel("Invite from the owner")).toBeEnabled();
  if (!expires) {
    await expect(button("Join verified Cluster")).toBeDisabled();
    await check.check();
    await expect(button("Join verified Cluster")).toBeEnabled();
    return;
  }
  await expect(page.getByText(/fingerprint below/)).toHaveCount(0);
  await button("Close profiles").click();
  await expect(button("Set up or manage profiles")).toHaveCount(0);
  await expect(button("Join verified Cluster")).toBeDisabled();
});

for (const success of [true, false]) test(`a late join reply cannot replace the next workspace (success=${success})`, async ({ page }) => {
  const { button, switchWorkspace } = await openInvite(page);
  let join!: (route: Route) => void;
  const pending = new Promise<Route>(resolve => { join = resolve; });
  await page.route("**/agent-network/join", join);
  await page.getByLabel("Every group matches the owner’s code.").check();
  await button("Join verified Cluster").click();
  const request = await pending;
  await switchWorkspace();
  const refreshed = page.waitForResponse("**/agent-network/status");
  if (success) await request.fulfill({ json: { state: "joined", network_id: "team" } });
  else await request.abort();
  await refreshed;
  await expect(button("I already have an invite")).toBeVisible();
  await expect(page.getByText(/Open All Clusters to check/)).toHaveCount(0);
});

test("returning after an update keeps a Cluster draft until cleared", async ({ page }) => {
  await openNetwork(page);
  await page.getByRole("button", { name: "Create a Cluster", exact: true }).click();
  const name = page.getByLabel("Cluster name", { exact: true });
  await name.fill("Unfinished Cluster");
  await page.route("**/healthz", route => route.fulfill({ headers: { "X-Guard-Dashboard-Build": "new" }, body: "ok" }));
  await page.evaluate(() => {
    const meta = document.createElement("meta");
    meta.name = "guard-dashboard-build";
    meta.content = "old";
    document.head.prepend(meta);
    window.addEventListener("beforeunload", event => {
      document.body.dataset.protected = String(event.defaultPrevented);
    }, { once: true });
    window.dispatchEvent(new Event("focus"));
  });
  await expect(page.locator("body")).toHaveAttribute("data-protected", "true");
  await expect(name).toHaveValue("Unfinished Cluster");
  await name.fill("");
  const reload = page.waitForEvent("framenavigated", frame => frame === page.mainFrame());
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await reload;
  await expect(name).toHaveValue("");
});

test("retrying a status read preserves the scoped work name", async ({ page }) => {
  const { openTab } = await openNetwork(page);
  await page.getByRole("button", { name: "Labs", exact: true }).click();
  await openTab("Agents");
  await page.route("**/broker/pair", route => route.fulfill({ json: {
    account: { account_suffix: "11223344", workspace_suffix: "55667788" }, scope: "a".repeat(64), profiles: [],
  } }));
  await page.getByRole("button", { name: "Set up or manage profiles" }).click();
  const draft = page.getByLabel("Work name");
  await draft.fill("Design");
  await page.route("**/agent-network/status", route => route.abort(), { times: 1 });
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(draft).toHaveValue("Design");
  const canReload = () => page.evaluate(() => window.dispatchEvent(new Event("beforeunload", { cancelable: true })));
  expect(await canReload()).toBe(false);
  await draft.fill("");
  expect(await canReload()).toBe(true);
});
