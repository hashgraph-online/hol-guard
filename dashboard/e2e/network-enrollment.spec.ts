import { expect, test, type Page } from "@playwright/test";
import { defaultSettingsPayload, emptyInventoryPayload, emptyPoliciesPayload, emptyReceiptsPayload, freeStateSnapshot } from "./fixture-states";

const ownerKey = "fixture-owner-token";
const runtimeId = "68294d43-217b-4e5b-8fac-1ef6759653a8";
const uaid = "uaid:aid:fixture;uid=fixture;registry=hol;proto=a2a;nativeId=runtime%3Afixture";
const storageKey = "guard-network-enrollment-confirmation-v1";
const confirmation = {
  display_name: "Research agent",
  declared_provider: "other",
  quote_id: "6a370b6e-842b-40fe-9b76-2f1fa66c4132",
  accepted_fee_credits: 7,
};

type EnrollmentMode = "recover" | "refuse" | "stale" | "stale-pending" | "manual" | "pending";

async function openNetwork(page: Page, mode: EnrollmentMode = "recover") {
  const calls: Array<{ action: string; body: unknown }> = [];
  const expiresAt = new Date(Date.now() + 60_000).toISOString();
  let registrationRequests = 0;
  let statusRequests = 0;
  let releaseFirst!: () => void;
  const delayFirst = new Promise<void>((resolve) => { releaseFirst = resolve; });
  await page.route("**/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    let json: unknown = {};
    if (path.endsWith("/initialize")) json = { auth_token: "test-session" };
    else if (path === "/v1/runtime") json = freeStateSnapshot;
    else if (path === "/v1/requests") json = { items: [], next_cursor: null, total_pending_count: 0, total_count: 0 };
    else if (path === "/v1/receipts") json = emptyReceiptsPayload;
    else if (path === "/v1/policy") json = emptyPoliciesPayload;
    else if (path === "/v1/inventory") json = emptyInventoryPayload;
    else if (path === "/v1/settings") json = {
      ...defaultSettingsPayload,
      settings: { ...defaultSettingsPayload.settings, network_alpha_eligible: true, experimental_agent_networks_enabled: true },
    };
    else if (path === "/v1/agent-network/status") json = { enabled: true, networks: 0, local_networks: [] };
    else if (path === "/v1/agent-network/agents") json = { items: [], recovery_required: false };
    else if (path.startsWith("/v1/agent-network/broker/")) {
      const action = path.slice("/v1/agent-network/broker/".length);
      calls.push({ action, body: request.postDataJSON() });
      if (action === "quote") {
        json = { quote_id: confirmation.quote_id, expires_at: expiresAt, registration_fee_credits: 7 };
      } else if (action === "register") {
        registrationRequests += 1;
        if (registrationRequests === 1) {
          if (mode === "stale" || mode === "stale-pending") await delayFirst;
          else if (mode !== "pending") return route.fulfill({ status: 503, json: { error: "unavailable" } });
        } else if (mode === "stale") {
          return route.fulfill({ json: { runtime_id: runtimeId, registration: "registered", uaid, awaiting_credits: false } });
        } else if (mode === "stale-pending") {
          return route.fulfill({ status: 503, json: { error: "unavailable" } });
        }
        if (mode === "refuse") return route.fulfill({ status: 409, json: { error: "broker_enrollment_conflict" } });
        return route.fulfill({ status: 202, json: { runtime_id: runtimeId, registration: "pending", uaid: null, awaiting_credits: false } });
      } else if (action === "registration") {
        statusRequests += 1;
        if (mode === "stale-pending") return route.fulfill({ status: 503, json: { error: "unavailable" } });
        if (statusRequests === 1 && mode !== "manual") json = { runtime_id: runtimeId, registration: "pending", uaid: null, awaiting_credits: true };
        else json = { runtime_id: runtimeId, registration: "registered", uaid, awaiting_credits: false };
      } else if (action === "pair") {
        return route.fulfill({ status: 201, json: { runtime_id: runtimeId, state: "paired", relay_uaid: uaid } });
      } else {
        return route.fulfill({ status: 404 });
      }
    }
    await route.fulfill({ json });
  });
  await page.goto("/networks?guardDaemon=http://127.0.0.1:4175");

  const openTab = (name: "Agents" | "Activity" | "Work") => page.getByRole("navigation", { name: "Network sections" })
    .getByRole("button", { name, exact: true }).click();
  return { calls, openTab, releaseFirst };
}

test("returning to Work clears a failed read after a successful reload", async ({ page }) => {
  const { openTab } = await openNetwork(page);
  let first = true;
  await page.route("**/v1/agent-network/work", (route) => {
    if (!first) return route.fulfill({ json: { items: [] } });
    first = false;
    return route.fulfill({ status: 500, json: { error: "read_failed" } });
  });
  await openTab("Work");
  const failure = page.getByText(/Guard could not load work/);
  await expect(failure).toBeVisible();
  await openTab("Activity");
  await openTab("Work");
  await expect(page.getByText("No delegated work has been requested.")).toBeVisible();
  await expect(failure).toHaveCount(0);
});

test("work deadlines enable expiry without refreshing or replacing local controls", async ({ page }) => {
  const start = Date.now();
  await page.clock.install({ time: start });
  const { openTab } = await openNetwork(page);
  await page.route("**/v1/agent-network/work**", route => route.fulfill({ json: {
    items: [1, 2].map(id => ({
      work_id: "job-" + id, state: "running", mode: "run", budget_units: 1,
      deadline_at: new Date(start + id * 60_000).toISOString(),
    })),
  } }));
  await openTab("Work");
  const pause = page.getByRole("button", { name: "Pause job-1" });
  const expire = page.getByRole("button", { name: /Mark expired job-/ });
  await expect(pause).toBeEnabled();
  await expect(expire).toHaveCount(0);
  await page.clock.fastForward(60_000);
  await expect(expire).toHaveCount(1);
  await expect(pause).toBeEnabled();
  await page.clock.fastForward(60_000);
  await expect(expire).toHaveCount(2);
});

test("work retries a failed first read after a stop without repeating the command", async ({ page }) => {
  const { openTab } = await openNetwork(page);
  let sent = 0;
  let failed = false;
  await page.route("**/v1/agent-network/work**", route => {
    if (route.request().method() === "POST") {
      sent++;
      return route.fulfill({ status: 202, json: { work_id: "job-1", state: "running" } });
    }
    if (sent && !failed) {
      failed = true;
      return route.abort();
    }
    return route.fulfill({ json: { items: [{
      work_id: "job-1", state: sent ? "stopped" : "running", mode: "run", budget_units: 1,
      deadline_at: "2099-01-01T00:00:00Z",
    }] } });
  });
  await openTab("Work");
  await page.getByRole("button", { name: "Stop job-1" }).click();
  await expect(page.getByText(/Guard could not load work/)).toBeVisible();
  await expect(page.getByText("Stop requested", { exact: true })).toBeVisible();
  await expect(page.getByText("Stopped", { exact: true })).toBeVisible({ timeout: 8000 });
  expect(sent).toBe(1);
});

test("a lost stop reply stays uncertain until a receipt arrives and never resends the command", async ({ page }) => {
  const start = Date.now();
  await page.clock.install({ time: start });
  const { openTab } = await openNetwork(page);
  let sent = 0;
  let confirmed = false;
  let readsAfterStop = 0;
  let releasePoll!: () => void;
  const slowPoll = new Promise<void>(resolve => { releasePoll = resolve; });
  await page.route("**/v1/agent-network/work**", async route => {
    const request = route.request();
    if (request.method() === "POST") {
      sent++;
      expect(request.url()).toMatch(/\/work\/job-1\/stop$/);
      expect(request.postDataJSON()).toEqual({});
      return route.abort();
    }
    if (sent && ++readsAfterStop === 2) return route.abort();
    if (readsAfterStop === 4) await slowPoll;
    return route.fulfill({ json: { items: [{
      work_id: "job-1", state: confirmed ? "stopped" : "running", mode: "run", budget_units: 1,
      deadline_at: new Date(start + 60000).toISOString(),
      pending_control: sent && !confirmed ? { action: "stop", requested_at: new Date(start).toISOString() } : null,
    }] } });
  });
  await openTab("Work");
  await page.getByRole("button", { name: "Stop job-1" }).click();
  await expect(page.getByText("Stop requested", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Stop job-1" })).toHaveCount(0);
  await page.clock.fastForward(3100);
  await expect(page.getByText(/Guard could not load work/)).toBeVisible();
  await expect(page.getByText("Stop requested", { exact: true })).toBeVisible();
  await page.clock.fastForward(3100);
  await expect(page.getByText(/Guard could not load work/)).toHaveCount(0);
  expect(readsAfterStop).toBeGreaterThanOrEqual(3);
  await page.clock.fastForward(22500);
  await expect.poll(() => readsAfterStop).toBe(4);
  await page.clock.fastForward(2000);
  await expect(page.getByText("Status unknown", { exact: true })).toBeVisible();
  releasePoll();
  await expect(page.getByRole("button", { name: "Refresh work" })).toBeEnabled();
  confirmed = true;
  await page.getByRole("button", { name: "Refresh work" }).click();
  await expect(page.getByText("Stopped", { exact: true })).toBeVisible();
  expect(sent).toBe(1);
});

test("work cancellation reloads after a conflict and blocks duplicate changes", async ({ page }) => {
  const { openTab } = await openNetwork(page);
  const requests: string[] = [];
  let releaseReload!: () => void;
  const holdReload = new Promise<void>((resolve) => { releaseReload = resolve; });
  let releaseRetry!: () => void;
  const holdRetry = new Promise<void>((resolve) => { releaseRetry = resolve; });
  let state = "awaiting_approval";
  await page.route("**/v1/agent-network/work**", async (route) => {
    const request = route.request();
    requests.push(request.method());
    if (request.method() === "GET") {
      if (state === "approved") await holdReload;
      return route.fulfill({ json: { items: [{
        work_id: "review #7", state, mode: "plan", budget_units: 12, deadline_at: "2099-01-01T00:00:00Z",
      }] } });
    }
    expect(new URL(request.url()).pathname).toBe("/v1/agent-network/work/review%20%237/cancel");
    if (state === "awaiting_approval") {
      state = "approved";
      return route.fulfill({ status: 409, json: { error: "work_state_conflict" } });
    }
    await holdRetry;
    state = "canceled";
    return route.fulfill({ json: { work_id: "review #7", state, result_digest: null } });
  });
  await openTab("Work");
  const cancel = page.getByRole("button", { name: "Cancel review #7" });
  await cancel.click();
  await expect(page.getByText(/Guard could not confirm the change/)).toBeVisible();
  await expect(cancel).toBeDisabled();
  releaseReload();
  await expect(page.getByText("Approved", { exact: true })).toBeVisible();
  await expect(page.getByText(/Guard could not confirm the change/)).toBeVisible();
  await cancel.click();
  await expect(cancel).toBeDisabled();
  await openTab("Activity");
  await openTab("Work");
  await expect(cancel).toBeDisabled();
  releaseRetry();
  await expect(page.getByText("Canceled", { exact: true })).toBeVisible();
  await expect(cancel).toHaveCount(0);
  await expect(page.getByText(/Guard could not confirm the change/)).toHaveCount(0);
  expect(requests).toEqual(["GET", "POST", "GET", "POST", "GET"]);
});

async function enrollFixture(page: Page, mode: EnrollmentMode = "recover") {
  const { calls, openTab, releaseFirst } = await openNetwork(page, mode);
  const panel = page.getByRole("region", { name: "Register an agent with Broker" });
  const readSaved = () => page.evaluate((key) => {
    const saved = sessionStorage.getItem(key);
    return saved === null ? null : JSON.parse(saved);
  }, storageKey);
  await openTab("Agents");
  await expect(panel.getByLabel("Broker API key")).toHaveAttribute("type", "password");
  await panel.getByLabel("Broker API key").fill(ownerKey);
  const name = panel.getByRole("textbox", { name: "Agent name" });
  const quote = panel.getByRole("button", { name: "Get registration quote" });
  await name.fill("Research\u0085agent");
  await expect(name).toHaveAttribute("aria-invalid", "true");
  await expect(name).toHaveAccessibleDescription("Use up to 120 characters and remove any control characters.");
  await expect(quote).toBeDisabled();
  expect(calls).toEqual([]);
  expect(await readSaved()).toBeNull();
  await name.fill(confirmation.display_name);
  await quote.click();
  const accept = panel.getByRole("button", { name: "Register for 7 credits" });
  await expect(accept).toBeEnabled();
  expect(calls).toEqual([{ action: "quote", body: { owner_key: ownerKey } }]);
  await accept.click();
  return { calls, openTab, panel, readSaved, releaseFirst };
}

test("paid registration requires a recoverable confirmation", async ({ page }) => {
  await page.addInitScript((key) => {
    const originalSetItem = Storage.prototype.setItem;
    Storage.prototype.setItem = function (name, value) {
      if (name === key) throw new DOMException("Storage blocked", "QuotaExceededError");
      originalSetItem.call(this, name, value);
    };
  }, storageKey);
  const { calls, panel, readSaved } = await enrollFixture(page, "pending");
  await expect(panel.getByRole("alert")).toContainText("Guard needs session storage to recover a paid registration.");
  await expect(panel.getByRole("button", { name: "Register for 7 credits" })).toBeEnabled();
  expect(calls.map(({ action }) => action)).toEqual(["quote"]);
  expect(await readSaved()).toBeNull();
});

test("a saved in-memory runtime ID selects status before a quote retry", async ({ page }) => {
  const { calls, panel, readSaved } = await enrollFixture(page, "pending");
  await expect(panel.getByLabel("Registration ID")).toHaveValue(runtimeId);
  await panel.getByRole("button", { name: "Back to saved registration" }).click();
  await panel.getByRole("button", { name: "Check saved registration" }).click();
  await expect(panel.getByText("Add credits to your Broker account.", { exact: false })).toBeVisible();
  expect(calls.map(({ action }) => action)).toEqual(["quote", "register", "registration"]);
  expect(calls.at(-1)?.body).toEqual({ owner_key: ownerKey, runtime_id: runtimeId });
  expect(await readSaved()).toEqual({ ...confirmation, runtime_id: runtimeId });
});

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
  await expect(retry).toBeDisabled();
  await expect(panel.getByLabel("Broker API key")).toHaveValue("");
  expect(calls).toHaveLength(2);
  await panel.getByLabel("Broker API key").fill(ownerKey);
  await retry.click();
}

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
  await expect(panel.getByLabel("Broker API key")).toHaveValue("");
  const check = panel.getByRole("button", { name: "Check registration", exact: true });
  await expect(check).toBeDisabled();
  await panel.getByLabel("Broker API key").fill(ownerKey);
  await check.click();
  await expect(panel.getByText("Add credits to your Broker account.", { exact: false })).toBeVisible();
  await check.click();
  await expect(panel.getByText(uaid, { exact: true })).toBeVisible();
  expect(await readSaved()).toBeNull();
  await panel.getByRole("button", { name: "Connect agent" }).click();
  await expect(panel.getByText("Agent connected.", { exact: false })).toBeVisible();
  await panel.getByRole("button", { name: "Register another agent" }).click();
  await expect(panel.getByRole("button", { name: "Get registration quote" })).toBeDisabled();
  await expect(panel.getByLabel("Broker API key")).toHaveValue("");
  const exactRequest = { ...confirmation, owner_key: ownerKey };
  const runtimeRequest = { runtime_id: runtimeId, owner_key: ownerKey };
  expect(calls).toEqual([
    { action: "quote", body: { owner_key: ownerKey } },
    { action: "register", body: exactRequest },
    { action: "register", body: exactRequest },
    { action: "registration", body: runtimeRequest },
    { action: "registration", body: runtimeRequest },
    { action: "pair", body: runtimeRequest },
  ]);
});

test("a refused receipt keeps the exact confirmation until the user clears it", async ({ page }) => {
  const fixture = await enrollFixture(page, "refuse");
  const { calls, panel, readSaved } = fixture;
  await retryExpired(page, fixture);
  await expect(panel.getByRole("alert")).toContainText("Broker rejected this confirmation");
  await expect(panel.getByRole("button", { name: "Get registration quote" })).toHaveCount(0);
  expect(await readSaved()).toEqual(confirmation);
  await panel.getByRole("button", { name: "Clear rejected confirmation" }).click();
  await expect(panel.getByRole("button", { name: "Get registration quote" })).toBeVisible();
  expect(await readSaved()).toBeNull();
  const exactRequest = { ...confirmation, owner_key: ownerKey };
  expect(calls).toEqual([
    { action: "quote", body: { owner_key: ownerKey } },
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
      await openTab("Activity");
      await openTab("Agents");
      await panel.getByLabel("Broker API key").fill(ownerKey);
      await panel.getByRole("button", { name: "Retry saved registration" }).click();
      if (mode === "stale") {
        await expect(panel.getByText(uaid, { exact: true })).toBeVisible();
        expect(await readSaved()).toBeNull();
      } else {
        await expect(panel.getByRole("alert")).toContainText("Guard could not confirm the outcome");
        expect(await readSaved()).toEqual(confirmation);
      }

      const delayed = page.waitForResponse((response) => response.url().endsWith("/broker/register") && response.status() === 202);
      releaseFirst();
      await (await delayed).finished();
      if (mode === "stale-pending") {
        await expect.poll(readSaved).toEqual({ ...confirmation, runtime_id: runtimeId });
        await panel.getByRole("button", { name: "Retry saved registration" }).click();
        await expect(panel.getByRole("alert")).toContainText("Guard could not complete this request");
        expect(calls.at(-1)).toEqual({ action: "registration", body: { runtime_id: runtimeId, owner_key: ownerKey } });
        expect(await readSaved()).toEqual({ ...confirmation, runtime_id: runtimeId });
      }
      await openTab("Activity");
      await openTab("Agents");
      if (mode === "stale") {
        await expect(panel.getByRole("button", { name: "Get registration quote" })).toBeVisible();
        expect(await readSaved()).toBeNull();
      } else {
        await expect(panel.getByLabel("Registration ID")).toHaveValue(runtimeId);
        expect(await readSaved()).toEqual({ ...confirmation, runtime_id: runtimeId });
      }
    } finally {
      releaseFirst();
    }
  });
}

test("a manually resolved registration requires explicit confirmation cleanup", async ({ page }) => {
  const { calls, panel, readSaved } = await enrollFixture(page, "manual");
  await expect(panel.getByRole("alert")).toContainText("Guard could not confirm the outcome");
  await panel.getByRole("button", { name: "Check an existing registration" }).click();
  await panel.getByLabel("Registration ID").fill(runtimeId);
  await panel.getByRole("button", { name: "Check registration", exact: true }).click();
  await expect(panel.getByText(uaid, { exact: true })).toBeVisible();
  expect(await readSaved()).toEqual(confirmation);
  await panel.getByRole("button", { name: "Clear saved confirmation" }).click();
  await expect(panel.getByRole("button", { name: "Register another agent" })).toBeVisible();
  expect(await readSaved()).toBeNull();
  expect(calls.map(({ action }) => action)).toEqual(["quote", "register", "registration"]);
});
