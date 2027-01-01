import { expect, test, type Page } from "@playwright/test";
import { openNetwork, enrollFixture, intent_id, selection, runtimeId, uaid, storageKey, confirmation } from "./network-enrollment-fixtures";

async function retryExpired(page: Page, { calls, openTab, panel, readSaved }: Awaited<ReturnType<typeof enrollFixture>>) {
  await expect(panel.getByRole("alert")).toContainText("Guard could not confirm the outcome");
  expect(await readSaved()).toEqual(confirmation);

  await page.addInitScript(() => {
    const originalNow = Date.now;
    Date.now = () => originalNow() + 120_000;
  });
  await page.reload();
  await openTab("Agents");
  const retry = panel.getByRole("button", { name: "Retry saved registration" });
  await expect(retry).toBeEnabled();
  await expect(panel.getByLabel("Broker API key")).toHaveCount(0);
  expect(calls).toHaveLength(2);
  await retry.click();
}

test("alpha access loss hides the paid receipt until Guard verifies it again", async ({ page }) => {
  const { panel, calls, readSaved } = await enrollFixture(page);
  const retry = panel.getByRole("button", { name: "Retry saved registration" });
  await page.route("**/broker/intent", route => route.fulfill({
    status: 503, json: { error: "alpha_capability_invalid" },
  }), { times: 1 });
  await retry.click();
  await expect(panel.getByRole("alert")).toContainText("couldn’t verify online Clusters access");
  await expect(retry).toHaveCount(0);
  await expect(panel).not.toContainText(confirmation.display_name);
  expect(await readSaved()).toEqual(confirmation);
  await panel.getByRole("button", { name: "Check saved registration" }).click();
  await expect(retry).toBeEnabled();
  expect(calls.map(call => call.action)).toEqual(["quote", "register"]);
});

test("expired unconfirmed receipt releases the form without replaying registration", async ({ page }) => {
  const { panel, readSaved, calls, openTab } = await enrollFixture(page, "unsent");
  await expect(panel.getByRole("alert")).toContainText("Guard could not confirm the outcome");
  await page.reload();
  await openTab("Agents");
  await expect(panel.getByRole("alert")).toContainText("expired before Guard confirmed");
  await expect(panel.getByRole("button", { name: "Get registration quote" })).toBeVisible();
  expect(await readSaved()).toBeNull();
  expect(calls.map(call => call.action)).toEqual(["quote", "register"]);
});

test("paid agent enrollment resumes an expired confirmation and its pending identity after reload", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const fixture = await enrollFixture(page);
  const { calls, openTab, panel, readSaved } = fixture;
  await retryExpired(page, fixture);
  await expect(panel.getByText("Registration is pending.", { exact: false })).toBeVisible();
  expect(await readSaved()).toEqual({ ...confirmation, runtime_id: runtimeId });
  await page.reload();
  await openTab("Agents");
  await expect(panel.getByLabel("Registration ID")).toHaveValue(runtimeId);
  await expect(panel.getByLabel("Broker API key")).toHaveCount(0);
  const check = panel.getByRole("button", { name: "Check registration", exact: true });
  await expect(check).toBeEnabled();
  await check.click();
  await expect(panel.getByText("Add credits to your Broker account.", { exact: false })).toBeVisible();
  await check.click();
  await expect(panel.getByText("Registration saved. Connect to Guard to finish.")).toBeVisible();
  await expect(panel.getByText(uaid, { exact: true })).toHaveCount(1);
  await expect(panel.getByText(uaid, { exact: true })).toBeHidden();
  await expect(page.getByText(uaid, { exact: true }).filter({ visible: true })).toHaveCount(0);
  await panel.getByText("Messaging address", { exact: true }).click();
  await expect(panel.getByText(uaid, { exact: true })).toBeVisible();
  expect(await readSaved()).toEqual({ ...confirmation, runtime_id: runtimeId });
  await panel.getByRole("button", { name: "Connect agent" }).click();
  await expect.poll(readSaved).toBeNull();
  await expect(panel.getByText("Connected. You can now set up messaging in your Cluster.")).toBeVisible();
  await expect(panel).not.toContainText(uaid);
  await panel.getByRole("button", { name: "Register another agent" }).click();
  await expect(panel.getByRole("button", { name: "Get registration quote" })).toBeDisabled();
  await expect(panel.getByLabel("Broker API key")).toHaveCount(0);
  const exactRequest = confirmation;
  const runtimeRequest = { runtime_id: runtimeId, intent_id };
  expect(calls).toEqual([
    { action: "quote", body: selection },
    { action: "register", body: exactRequest },
    { action: "register", body: exactRequest },
    { action: "registration", body: runtimeRequest },
    { action: "registration", body: runtimeRequest },
    { action: "pair", body: runtimeRequest },
  ]);
});

test("a refused receipt cannot be discarded before reconciliation", async ({ page }) => {
  const fixture = await enrollFixture(page, "refuse");
  const { calls, panel, readSaved } = fixture;
  await retryExpired(page, fixture);
  await expect(panel.getByRole("alert")).toContainText("Broker rejected this confirmation");
  await expect(panel.getByRole("button", { name: "Get registration quote" })).toHaveCount(0);
  expect(await readSaved()).toEqual(confirmation);
  await expect(panel.getByRole("button", { name: /Clear/ })).toHaveCount(0);
  expect(await readSaved()).toEqual(confirmation);
  const exactRequest = confirmation;
  expect(calls).toEqual([
    { action: "quote", body: selection },
    { action: "register", body: exactRequest },
    { action: "register", body: exactRequest },
  ]);
});

for (const { mode, title } of [
  { mode: "stale", title: "an older confirmation response cannot restore completed recovery" },
  { mode: "stale-pending", title: "a pending identity survives a newer failed retry" },
] as const) {
  test(title, async ({ page }) => {
    const { calls, openTab, panel, readSaved, releaseFirst } = await enrollFixture(page, mode);
    try {
      await expect.poll(() => calls).toHaveLength(2);
      await openTab("Your Clusters");
      await openTab("Agents");
      await panel.getByRole("button", { name: "Retry saved registration" }).click();
      if (mode === "stale") {
        await expect(panel.getByText("Registration saved. Connect to Guard to finish.")).toBeVisible();
        await expect(panel.getByText(uaid, { exact: true })).toHaveCount(1);
        await expect(panel.getByText(uaid, { exact: true })).toBeHidden();
        await expect(page.getByText(uaid, { exact: true }).filter({ visible: true })).toHaveCount(0);
        await panel.getByText("Messaging address", { exact: true }).click();
        await expect(panel.getByText(uaid, { exact: true })).toBeVisible();
        expect(await readSaved()).toEqual({ ...confirmation, runtime_id: runtimeId });
      } else {
        await expect(panel.getByRole("alert")).toContainText("Guard could not confirm the outcome");
        expect(await readSaved()).toEqual(confirmation);
      }

      const delayed = page.waitForResponse((response) => response.url().endsWith("/broker/register") && response.status() === 202);
      releaseFirst();
      await (await delayed).finished();
      if (mode === "stale-pending") {
        await panel.getByRole("button", { name: "Check saved registration" }).click();
        await expect.poll(readSaved).toEqual({ ...confirmation, runtime_id: runtimeId });
        await panel.getByRole("button", { name: "Check registration", exact: true }).click();
        await expect(panel.getByRole("alert")).toContainText("Guard could not complete this request");
        expect(calls.at(-1)).toEqual({ action: "registration", body: { runtime_id: runtimeId, intent_id } });
        expect(await readSaved()).toEqual({ ...confirmation, runtime_id: runtimeId });
      }
      await openTab("Your Clusters");
      await openTab("Agents");
      if (mode === "stale") {
        await expect(panel.getByLabel("Registration ID")).toHaveValue(runtimeId);
        expect(await readSaved()).toEqual({ ...confirmation, runtime_id: runtimeId });
      } else {
        await expect(panel.getByLabel("Registration ID")).toHaveValue(runtimeId);
        expect(await readSaved()).toEqual({ ...confirmation, runtime_id: runtimeId });
      }
    } finally {
      releaseFirst();
    }
  });
}

test("a lost registration reply uses native status on the primary retry", async ({ page }) => {
  const { calls, panel } = await enrollFixture(page, "manual");
  await expect(panel.getByRole("alert")).toContainText("Guard could not confirm the outcome");
  await panel.getByRole("button", { name: "Retry saved registration" }).click();
  await expect(panel.getByText("Registration saved. Connect to Guard to finish.")).toBeVisible();
  await expect(panel.getByText(uaid, { exact: true })).toHaveCount(1);
  await expect(panel.getByText(uaid, { exact: true })).toBeHidden();
  await expect(page.getByText(uaid, { exact: true }).filter({ visible: true })).toHaveCount(0);
  await panel.getByText("Messaging address", { exact: true }).click();
  await expect(panel.getByText(uaid, { exact: true })).toBeVisible();
  expect(calls.map(c => c.action)).toEqual(["quote","register","registration"]);
});

test("a withdrawn unspent quote frees the selection before expiry", async ({ page }) => {
  const { panel, readSaved, calls } = await enrollFixture(page, "unsent");
  await page.route("**/broker/intent", route => route.fulfill({ json: {
    runtime_id: null, confirmed: false, expired: false, cancelled: true,
  } }));
  await panel.getByRole("button", { name: "Check saved registration" }).click();
  await expect(panel.getByRole("alert")).toContainText("selected run or Cluster is unavailable");
  await expect(panel.getByLabel("Managed agent")).toBeVisible();
  expect(await readSaved()).toBeNull();
  expect(calls.map(c => c.action)).toEqual(["quote", "register"]);
});

for (const focus of [true, false]) test(`pairing recovers a stored connection once after ${focus ? "focus" : "a lost reply"}`, async ({ page }) => {
  const { panel, readSaved } = await enrollFixture(page, "pending");
  const check = panel.getByRole("button", { name: "Check registration", exact: true });
  await check.click();
  await expect(panel.getByText(/Add credits/)).toBeVisible();
  await check.click();
  let pairs = 0;
  await page.route("**/broker/pair", async route => {
    pairs++;
    if (focus) await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await page.route("**/broker/intent", intent => intent.fulfill({ json: {
      runtime_id: runtimeId, confirmed: true, expired: false, connected: true,
    } }));
    if (!focus) return route.fulfill({ status: 503, json: { error: "lost" } });
    await route.fulfill({ json: { runtime_id: runtimeId, state: "paired", relay_uaid: uaid } });
  });
  await panel.getByRole("button", { name: "Connect agent" }).click();
  if (!focus) {
    await expect(panel.getByRole("alert")).toBeVisible();
    await panel.getByRole("button", { name: "Connect agent" }).click();
  }
  await expect(panel.getByText("Connected. You can now set up messaging in your Cluster.")).toBeVisible();
  await expect(panel).not.toContainText(uaid);
  expect(await readSaved()).toBeNull();
  expect(pairs).toBe(1);
});

test("returning to Guard keeps the editing position in a manual agent name", async ({ page }) => {
  const { openTab, calls } = await openNetwork(page);
  await openTab("Agents");
  const name = page.getByLabel("Agent name", { exact: true });
  await name.fill("My agent");
  await name.evaluate((input: HTMLInputElement) => input.setSelectionRange(3, 3));
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  await page.route("**/v1/swarm", async route => {
    await pending;
    await route.fallback();
  });
  await page.evaluate(() => {
    window.dispatchEvent(new Event("blur"));
    window.dispatchEvent(new Event("focus"));
  });
  try {
    await expect(name).toBeHidden();
  } finally {
    release();
  }
  await expect(name).toBeFocused();
  await page.keyboard.type("local ");
  await expect(name).toHaveValue("My local agent");
  expect(calls).toEqual([]);
});

test("a failed focus refresh hides the draft until status returns and recovery follows status", async ({ page }) => {
  const { openTab } = await openNetwork(page);
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Add an agent to a Cluster" });
  await panel.getByLabel("Agent name").fill("Local draft");
  await page.route("**/agent-network/status", route => route.fulfill({ status: 503 }), { times: 1 });
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  const retry = page.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  await expect(panel).toBeHidden();
  await retry.click();
  await expect(panel.getByLabel("Agent name")).toHaveValue("Local draft");
  await page.route("**/agent-network/status", route => route.fulfill({ json: { enabled: true, recovery_required: true } }));
  await page.route("**/agent-network/recovery", route => route.fulfill({ json: { required: true } }));
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByText("Recover the local keys before opening a Cluster.")).toBeVisible();
  await expect(panel).toBeHidden();
  // A malformed audit reply must not unmount the recovery controls.
  await page.route("**/agent-network/audit", route => route.fulfill({ json: {} }));
  await openTab("History");
  await expect(page.getByText("Guard could not read local Cluster audit.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Acknowledge recovery" })).toBeVisible();
});

test("a different Cloud owner never sees another account's saved confirmation", async ({ page }) => {
  const { panel, openTab, calls } = await enrollFixture(page, "pending");
  await expect(panel.getByLabel("Registration ID")).toHaveValue(runtimeId);
  await openTab("Your Clusters");
  await page.route("**/broker/intent", route => route.fulfill({status:409,json:{error:"network_selection_changed"}}));
  await openTab("Agents");
  await expect(panel.getByRole("alert")).toContainText("Cloud workspace");
  await expect(panel).not.toContainText(confirmation.display_name);
  await expect(panel.getByLabel("Registration ID")).toHaveCount(0);
  await panel.getByRole("button", { name: "Set aside receipt" }).click();
  await expect(panel.getByLabel("Managed agent")).toBeVisible();
  await page.unroute("**/broker/intent");
  await panel.getByRole("button", { name: "Check earlier receipt" }).click();
  await expect(panel.getByLabel("Registration ID")).toHaveValue(runtimeId);
  expect(calls.map(c => c.action)).toEqual(["quote","register"]);
});

test("switching between two Cloud receipts preserves both and verifies the selected owner", async ({ page }) => {
  const { panel, openTab, calls } = await enrollFixture(page, "pending");
  await expect(panel.getByLabel("Registration ID")).toHaveValue(runtimeId);
  await openTab("Your Clusters");
  const other = { ...confirmation, intent_id: "e".repeat(64), display_name: "Other account" };
  await page.evaluate(({ key, receipt }) => {
    sessionStorage.setItem(key + "-parked", JSON.stringify(receipt));
    sessionStorage.setItem(key + "-slot", "second");
  }, { key: storageKey, receipt: other });
  await page.route("**/broker/intent", route => route.request().postDataJSON().intent_id === other.intent_id
    ? route.fulfill({ status: 409, json: { error: "network_selection_changed" } }) : route.fallback());
  await openTab("Agents");
  await expect(panel.getByRole("alert")).toContainText("Cloud workspace");
  await expect(panel).not.toContainText(other.display_name);
  await panel.getByRole("button", { name: "Check earlier receipt" }).click();
  await expect(panel.getByLabel("Registration ID")).toHaveValue(runtimeId);
  expect(await page.evaluate(key => sessionStorage.getItem(key + "-parked"), storageKey)).toEqual(JSON.stringify(other));
  expect(calls.map(c => c.action)).toEqual(["quote", "register"]);
});

test("workspace changes during a status check invalidate the response", async ({ page }) => {
  const { panel } = await enrollFixture(page, "pending");
  await expect(panel.getByLabel("Registration ID")).toHaveValue(runtimeId);
  let release!: () => void;
  const held = new Promise<void>(resolve => { release = resolve; });
  await page.route("**/broker/registration", async route => {
    await held;
    await route.fulfill({ json: { runtime_id: runtimeId, registration: "registered", uaid, awaiting_credits: false } });
  });
  const started = page.waitForRequest("**/broker/registration");
  await panel.getByRole("button", { name: "Check registration", exact: true }).click();
  await started;
  await page.route("**/broker/intent", route => route.fulfill({ status: 409, json: { error: "network_selection_changed" } }));
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  const settled = page.waitForResponse("**/broker/registration");
  release();
  await settled;
  await expect(panel.getByRole("alert")).toContainText("Cloud workspace");
  await expect(panel).not.toContainText(uaid);
  await expect(panel).not.toContainText(confirmation.display_name);
});

for (const offline of [false, true]) test(`an ended run can be replaced without another registration (offline=${offline})`, async ({ page }) => {
  const { panel, calls } = await enrollFixture(page, "pending");
  const check = panel.getByRole("button", { name: "Check registration", exact: true });
  await check.click();
  await expect(panel.getByText(/Add credits/)).toBeVisible();
  await check.click();
  await page.route("**/broker/pair", route => route.fulfill({ status: 409, json: { error: "network_run_ended" } }), { times: 1 });
  if (offline) await page.route("**/v1/swarm", route => route.fulfill({ status: 503, json: {} }), { times: 1 });
  await panel.getByRole("button", { name: "Connect agent" }).click();
  if (offline) {
    await expect(panel.getByRole("alert")).toContainText("couldn’t load your connected apps");
    await expect(panel.getByLabel("Replacement agent")).toHaveCount(0);
    await panel.getByRole("button", { name: "Refresh agents" }).click();
    await expect(panel.getByLabel("Replacement agent")).toBeVisible();
    expect(calls.some(c => c.action === "pair")).toBe(false);
  }
  const connect = panel.getByRole("button", { name: "Connect replacement agent" });
  await expect(connect).toBeDisabled();
  await panel.getByLabel("Replacement agent").selectOption(selection.agent_ref);
  await connect.click();
  await expect(panel.getByText("Connected. You can now set up messaging in your Cluster.")).toBeVisible();
  expect(calls.at(-1)?.body).toEqual({ intent_id, runtime_id: runtimeId, agent_ref: selection.agent_ref });
  expect(calls.filter(c => c.action === "register")).toHaveLength(1);
});

test("a change of account while the tab is in the background hides the pending receipt", async ({ page }) => {
  const { panel, calls } = await enrollFixture(page, "pending");
  await expect(panel.getByLabel("Registration ID")).toHaveValue(runtimeId);
  await page.route("**/broker/intent", route => route.fulfill({ status: 409, json: { error: "network_selection_changed" } }));
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(panel.getByRole("alert")).toContainText("Cloud workspace");
  await expect(panel).not.toContainText(confirmation.display_name);
  await expect(panel.getByLabel("Registration ID")).toHaveCount(0);
  expect(calls.map(c => c.action)).toEqual(["quote", "register"]);
});

test("double submission sends only the confirmed quote once", async ({ page }) => {
  const { panel, calls, releaseFirst } = await enrollFixture(page, "stale");
  try {
    await expect.poll(() => calls.length).toBe(2);
    await panel.locator("form").evaluate(form => {
      (form as HTMLFormElement).requestSubmit();
      (form as HTMLFormElement).requestSubmit();
    });
  } finally {
    releaseFirst();
  }
  await expect(panel.getByLabel("Registration ID")).toHaveValue(runtimeId);
  expect(calls).toEqual([{ action: "quote", body: selection }, { action: "register", body: confirmation }]);
});
