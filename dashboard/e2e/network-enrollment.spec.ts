import { expect, test, type Page } from "@playwright/test";
import { defaultSettingsPayload, emptyInventoryPayload, emptyPoliciesPayload, emptyReceiptsPayload, freeStateSnapshot } from "./fixture-states";

const intent_id = "f".repeat(64);
const selection = { agent_ref: "sha256:" + "a".repeat(64), network_id: "alpha" };
const runtimeId = "68294d43-217b-4e5b-8fac-1ef6759653a8";
const uaid = "uaid:aid:fixture;uid=fixture;registry=hol;proto=a2a;nativeId=runtime%3Afixture";
const storageKey = "guard-network-enrollment-confirmation-v2";
const confirmation = { intent_id,
  display_name: "Research agent",
  declared_provider: "other",
  quote_id: "6a370b6e-842b-40fe-9b76-2f1fa66c4132",
  accepted_fee_credits: 7,
};

type EnrollmentMode = "recover" | "refuse" | "stale" | "stale-pending" | "manual" | "pending" | "unsent";

async function openNetwork(page: Page, mode: EnrollmentMode = "recover") {
  const calls: Array<{ action: string; body: unknown }> = [];
  let epoch = "one";
  const expiresAt = new Date(Date.now() + 60_000).toISOString();
  let registrationRequests = 0;
  let associated = false;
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
    else if (path === "/v1/agent-network/status") json = { enabled: true, enrollment_auth: "cloud_dpop_v1",
      networks: 1, local_networks: [{ network_id: "alpha", display_name: "Labs", can_invite: true }] };
    else if (path === "/v1/swarm") json = {
      schema: "guard-swarm-snapshot.v1", epoch, observed_at_ms: 1, adapters: [],
      discovery: { state: "ready", limited: false, detail: "" },
      agents: ["managed", "observed"].map(origin => ({ origin,
        agent_ref: epoch === "one" ? selection.agent_ref : "sha256:" + "b".repeat(64), id: origin, label: "Local", harness: "codex",
        state: "running", workspace: null, task: "private", model: null, pid: null, activity: null, detail: "", started_at_ms: 1,
        updated_at_ms: 1, revision: 1, queued: 0, context_calls: 0, input_tokens: 0, output_tokens: 0,
        controls: { message: false, stop: false, steer: false, interrupt: false } })),
    };
    else if (path === "/v1/agent-network/agents") json = { items: [], recovery_required: false };
    else if (path.startsWith("/v1/agent-network/broker/")) {
      const action = path.slice("/v1/agent-network/broker/".length);
      if (action === "intent") {
        expect(request.postDataJSON()).toEqual({ intent_id, quote_id: confirmation.quote_id });
        return route.fulfill({ json: { runtime_id: associated || mode === "manual" ? runtimeId : null, confirmed: mode !== "unsent", expired: true } });
      }
      calls.push({ action, body: request.postDataJSON() });
      if (action === "quote") {
        json = { intent_id, quote_id: confirmation.quote_id, expires_at: expiresAt, registration_fee_credits: 7,
          billing: { account_suffix: "aa11bb22", workspace_suffix: "cc33dd44" } };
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
        associated = true;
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

  const openTab = (name: "Agents" | "Activity" | "Work" | "Audit") => page.getByRole("navigation", { name: "Network sections" })
    .getByRole("button", { name, exact: true }).click();
  return { calls, openTab, releaseFirst, restart: () => { epoch = "two"; } };
}

test("an owned identity survives a tab reload without sending a purchase or saving the UAID", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  const { calls, openTab } = await openNetwork(page, "manual");
  const link = { display_name: "Research", declared_provider: "other", link_existing_uaid: uaid };
  await page.route("**/broker/quote", route => {
    expect(route.request().postDataJSON()).toEqual({ ...selection, ...link });
    return route.fulfill({ json: { intent_id, quote_id: null, registration_fee_credits: 0,
      expires_at: new Date(Date.now() + 60000).toISOString(),
      billing: { account_suffix: "aa11bb22", workspace_suffix: "cc33dd44" } } });
  });
  await page.route("**/broker/register", route => {
    expect(route.request().postDataJSON()).toEqual({ intent_id, ...link });
    return route.fulfill({ json: { intent_id, runtime_id: runtimeId, uaid, registration: "linked" } });
  }, { times: 1 });
  await page.route("**/broker/intent", route => {
    expect(route.request().postDataJSON()).toEqual({ intent_id, quote_id: null });
    return route.fulfill({ json: { runtime_id: runtimeId, confirmed: true, expired: true } });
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
  await expect(panel.getByRole("button", { name: "Connect agent" })).toBeVisible();
  expect(await page.evaluate(key => sessionStorage.getItem(key), storageKey)).not.toContain(uaid);
  await page.reload();
  await openTab("Agents");
  await panel.getByRole("button", { name: "Check registration", exact: true }).click();
  await panel.getByRole("button", { name: "Connect agent" }).click();
  await expect(panel.getByText(/Agent connected/)).toBeVisible();
  expect(calls.map(c => c.action)).toEqual(["registration", "pair"]);
});

test("Swarm rechecks the run epoch before enrollment even when the name and ID match", async ({ page }) => {
  const { calls, restart } = await openNetwork(page);
  await page.goto("/swarm?agent=managed&guardDaemon=http://127.0.0.1:4175");
  const enroll = page.getByRole("button", { name: "Add to Network" });
  await expect(enroll).toBeVisible();
  await page.clock.install();
  await page.clock.pauseAt(new Date(Date.now() + 500));
  restart();
  await enroll.click();
  await expect(page.getByText(/That run is no longer available/)).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Managed agent" })).toHaveValue("");
  expect(calls).toEqual([]);
});

test("Swarm offers enrollment only for managed runs and keeps the selection on device", async ({ page }) => {
  const { calls } = await openNetwork(page);
  for (const origin of ["observed", "managed"]) {
    await page.goto("/swarm?agent=" + origin + "&guardDaemon=http://127.0.0.1:4175");
    await expect(page.getByText("Local", { exact: true }).first()).toBeVisible();
    const enroll = page.getByRole("button", { name: "Add to Network" });
    if (origin === "observed") {
      await expect(page.getByRole("button", { name: "App setup" })).toBeVisible();
      await expect(enroll).toHaveCount(0);
      continue;
    }
    await enroll.click();
    await expect(page.getByRole("combobox", { name: "Managed agent" })).toHaveValue(selection.agent_ref);
    await expect(page.getByRole("textbox", { name: "Agent name", exact: true })).toHaveValue("");
    expect(page.url()).not.toContain("aaa");
    expect(calls).toEqual([]);
  }
});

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
  await expect(panel.getByLabel("Broker API key")).toHaveCount(0);
  const agent = panel.getByLabel("Managed agent");
  await expect(agent.locator("option")).toHaveCount(2);
  await agent.selectOption(selection.agent_ref);
  await panel.getByLabel("Network for registration").selectOption("alpha");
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
  await expect(panel.getByText(/Bill Guard Cloud account …aa11bb22/)).toBeVisible();
  await expect(panel.getByText(/Workspace …cc33dd44/)).toBeVisible();
  await expect(panel.locator("time")).toHaveAttribute("datetime", /T/);
  await expect(panel.getByText(/publish “Research agent” with provider “other”/)).toBeVisible();
  expect(calls).toEqual([{ action: "quote", body: selection }]);
  await accept.click();
  return { calls, openTab, panel, readSaved, releaseFirst };
}

test("one Cloud consent request preserves the selection and never submits a purchase", async ({ page }) => {
  const { calls, openTab } = await openNetwork(page);
  let connects = 0;
  await page.route("**/v1/cloud/connect", route => {
    if (route.request().method() === "POST") {
      expect(route.request().postDataJSON()).toEqual({ network_enrollment: true });
      connects++;
      return route.fulfill({ status: 202, json: { connect_required: true, connect_flow: {
        purpose: "network_enrollment",
        state: "running", browser_opened: true, connect_url: "https://hol.org/guard/connect",
        authorize_url: "https://hol.org/api/guard/oauth/authorize?network_enrollment=on", poll_after_ms: 250,
      } } });
    }
    return route.fulfill({ json: { connect_required: false, connect_flow: null } });
  });
  await page.route("**/broker/quote", route => route.fulfill({
    status: 401, json: { error: "network_consent_required" },
  }), { times: 1 });
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Register an agent with Broker" });
  const agent = panel.getByLabel("Managed agent");
  await agent.selectOption(selection.agent_ref);
  await panel.getByLabel("Network for registration").selectOption("alpha");
  await panel.getByLabel("Agent name").fill("Research");
  const quote = panel.getByRole("button", { name: "Get registration quote" });
  await quote.click();
  await panel.getByRole("button", { name: "Continue with Guard Cloud" }).click();
  await expect(quote).toBeEnabled();
  await expect(agent).toHaveValue(selection.agent_ref);
  await expect(panel.getByLabel("Agent name")).toHaveValue("Research");
  expect(connects).toBe(1);
  expect(calls).toEqual([]);
  await quote.click();
  await expect(panel.getByRole("button", { name: "Register for 7 credits" })).toBeEnabled();
  expect(calls).toEqual([{ action: "quote", body: selection }]);
});

test("declined consent keeps the selection private and never repeats sign-in or charges", async ({ page }) => {
  const { calls, openTab } = await openNetwork(page);
  const marker = "credential-fixture-never-render";
  const submitted: string[] = [];
  const consoleMessages: string[] = [];
  page.on("console", message => consoleMessages.push(message.text()));
  page.on("request", request => submitted.push(request.url() + (request.postData() ?? "")));
  let starts = 0;
  let decline!: () => void;
  const decision = new Promise<void>(resolve => { decline = resolve; });
  let quotes = 0;
  let sessionRefreshes = 0;
  await page.route("**/v1/initialize", route => {
    sessionRefreshes++;
    return route.fulfill({ json: { auth_token: "rotated-session" } });
  });
  await page.route("**/broker/quote", route => {
    quotes++;
    return route.fulfill({ status: 401, json: { error: "network_consent_required" } });
  });
  await page.route("**/v1/cloud/connect", async route => {
    const starting = route.request().method() === "POST";
    if (starting) {
      starts++;
      expect(route.request().postDataJSON()).toEqual({ network_enrollment: true });
    } else await decision;
    return route.fulfill({ json: { connect_required: true, connect_flow: {
      purpose: "network_enrollment",
      state: starting ? "running" : "failed", browser_opened: true,
      title: "Connect Guard Cloud", action_label: "Sign in",
      connect_url: "https://hol.org/guard/connect", poll_after_ms: 250,
      authorize_url: starting ? "https://hol.org/api/guard/oauth/authorize?network_enrollment=on"
        : "https://hol.org/guard/connect?access_token=" + marker,
      detail: starting ? "" : "Declined " + marker,
    } } });
  });
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Register an agent with Broker" });
  await panel.getByLabel("Managed agent").selectOption(selection.agent_ref);
  await panel.getByLabel("Network for registration").selectOption("alpha");
  await panel.getByLabel("Agent name").fill("Research");
  await panel.getByRole("button", { name: "Get registration quote" }).click();
  const connect = panel.getByRole("button", { name: "Continue with Guard Cloud" });
  await connect.click();
  await expect(connect).toBeDisabled();
  decline();
  await expect(panel.getByRole("button", { name: "Retry connection" })).toBeEnabled();
  await expect(panel.getByLabel("Managed agent")).toHaveValue(selection.agent_ref);
  await expect(panel.getByLabel("Network for registration")).toHaveValue("alpha");
  await expect(panel.getByRole("link", { name: "Open sign-in" })).toHaveCount(0);
  await panel.getByRole("button", { name: "Back to agent selection" }).click();
  await expect(panel.getByRole("button", { name: "Get registration quote" })).toBeEnabled();
  await expect(panel.getByLabel("Agent name")).toHaveValue("Research");
  expect(starts).toBe(1);
  expect(quotes).toBe(1);
  expect(sessionRefreshes).toBe(0);
  expect(calls).toEqual([]);
  expect(await page.evaluate(() => JSON.stringify([document.documentElement.outerHTML, history.state,
    location.href, sessionStorage, localStorage]))).not.toContain(marker);
  expect([...submitted, ...consoleMessages].join(" ")).not.toContain(marker);
});

test("previous API-key references stay local and oversized quotes cannot be accepted", async ({ page }) => {
  const { openTab, calls } = await openNetwork(page);
  await page.evaluate(id => sessionStorage.setItem("guard-network-enrollment-confirmation-v1",
    JSON.stringify({ runtime_id: id, display_name: "Private old name" })), runtimeId);
  await page.route("**/broker/quote", route => route.fulfill({ json: {
    intent_id, quote_id: confirmation.quote_id, registration_fee_credits: 2147483648,
    expires_at: new Date(Date.now() + 60000).toISOString(),
  } }));
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Register an agent with Broker" });
  await panel.getByText("Earlier registration saved on this device").click();
  await expect(panel.getByText("Registration ID " + runtimeId)).toBeVisible();
  await expect(panel).not.toContainText("Private old name");
  await panel.getByRole("button", { name: "Check earlier registration" }).click();
  await expect(panel.getByText("Earlier registration is pending.")).toBeVisible();
  await panel.getByLabel("Managed agent").selectOption(selection.agent_ref);
  await panel.getByLabel("Network for registration").selectOption("alpha");
  await panel.getByLabel("Agent name").fill("Research");
  await panel.getByRole("button", { name: "Get registration quote" }).click();
  await expect(panel.getByRole("alert")).toContainText("could not complete");
  await expect(panel.getByRole("button", { name: /Register for/ })).toHaveCount(0);
  expect(calls).toEqual([{ action: "registration", body: { legacy_runtime_id: runtimeId } }]);
});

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
  await panel.getByRole("button", { name: "Check registration", exact: true }).click();
  await expect(panel.getByText("Add credits to your Broker account.", { exact: false })).toBeVisible();
  expect(calls.map(({ action }) => action)).toEqual(["quote", "register", "registration"]);
  expect(calls.at(-1)?.body).toEqual({ intent_id, runtime_id: runtimeId });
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
  await expect(retry).toBeEnabled();
  await expect(panel.getByLabel("Broker API key")).toHaveCount(0);
  expect(calls).toHaveLength(2);
  await retry.click();
}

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
  await expect(panel.getByText(uaid, { exact: true })).toBeVisible();
  expect(await readSaved()).toEqual({ ...confirmation, runtime_id: runtimeId });
  await panel.getByRole("button", { name: "Connect agent" }).click();
  await expect.poll(readSaved).toBeNull();
  await expect(panel.getByText("Agent connected.", { exact: false })).toBeVisible();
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
      await openTab("Activity");
      await openTab("Agents");
      await panel.getByRole("button", { name: "Retry saved registration" }).click();
      if (mode === "stale") {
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
      await openTab("Activity");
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
  await expect(panel.getByText(uaid, { exact: true })).toBeVisible();
  expect(calls.map(c => c.action)).toEqual(["quote","register","registration"]);
});

test("a withdrawn unspent quote frees the selection before expiry", async ({ page }) => {
  const { panel, readSaved, calls } = await enrollFixture(page, "unsent");
  await page.route("**/broker/intent", route => route.fulfill({ json: {
    runtime_id: null, confirmed: false, expired: false, cancelled: true,
  } }));
  await panel.getByRole("button", { name: "Check saved registration" }).click();
  await expect(panel.getByRole("alert")).toContainText("selected run or Network is unavailable");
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
  await expect(panel.getByText(/Agent connected/)).toBeVisible();
  await expect(panel).not.toContainText(uaid);
  expect(await readSaved()).toBeNull();
  expect(pairs).toBe(1);
});

test("a failed focus refresh hides the draft until status returns and recovery follows status", async ({ page }) => {
  const { openTab } = await openNetwork(page);
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Register an agent with Broker" });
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
  await expect(page.getByText("Recover the local keys before opening a Network.")).toBeVisible();
  await expect(panel).toBeHidden();
  // A malformed audit reply must not unmount the recovery controls.
  await page.route("**/agent-network/audit", route => route.fulfill({ json: {} }));
  await openTab("Audit");
  await expect(page.getByText("Guard could not read local Network audit.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Acknowledge recovery" })).toBeVisible();
});

test("a different Cloud owner never sees another account's saved confirmation", async ({ page }) => {
  const { panel, openTab, calls } = await enrollFixture(page, "pending");
  await expect(panel.getByLabel("Registration ID")).toHaveValue(runtimeId);
  await openTab("Activity");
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
  await openTab("Activity");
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

test("an ended run can be replaced explicitly without another registration", async ({ page }) => {
  const { panel, calls } = await enrollFixture(page, "pending");
  const check = panel.getByRole("button", { name: "Check registration", exact: true });
  await check.click();
  await expect(panel.getByText(/Add credits/)).toBeVisible();
  await check.click();
  await page.route("**/broker/pair", route => route.fulfill({ status: 409, json: { error: "network_run_ended" } }), { times: 1 });
  await panel.getByRole("button", { name: "Connect agent" }).click();
  const connect = panel.getByRole("button", { name: "Connect replacement agent" });
  await expect(connect).toBeDisabled();
  await panel.getByLabel("Replacement agent").selectOption(selection.agent_ref);
  await connect.click();
  await expect(panel.getByText(/Agent connected/)).toBeVisible();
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

test("manual relay codes clear immediately and never go to enrollment", async ({ page }) => {
  const { calls } = await openNetwork(page);
  const code = "hol_pair_" + "X".repeat(32);
  const logs: string[] = [];
  page.on("console", message => logs.push(message.text()));
  let submits = 0;
  await page.route("**/agent-network/connect-relay", route => {
    expect(route.request().postDataJSON()).toEqual({ pairing_code: code });
    submits++;
    return route.fulfill({ status: 403, json: { error: "broker_authorization_failed" } });
  });
  await page.getByRole("button", { name: "Join a Network", exact: true }).click();
  await page.getByText("Connect a relay for automatic membership updates").click();
  const input = page.getByLabel("One-time relay pairing code");
  await expect(input).toHaveAttribute("type", "password");
  await input.fill(code);
  await page.getByRole("button", { name: "Connect relay", exact: true }).click();
  await expect(input).toHaveValue("");
  await expect(page.getByText(/get a fresh pairing code/)).toBeVisible();
  expect(submits).toBe(1);
  expect(calls).toEqual([]);
  const exposed = await page.evaluate(() => JSON.stringify([document.body.innerHTML, location.href, history.state, sessionStorage, localStorage]));
  expect(exposed + logs.join("")).not.toContain(code);
});
