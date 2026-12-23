import { expect, test } from "@playwright/test";
import { openNetwork, enrollFixture, intent_id, selection, runtimeId, storageKey, confirmation } from "./network-enrollment-fixtures";

test("a default on another device never substitutes a different public work name", async ({ page }) => {
  const { openTab, calls } = await openNetwork(page);
  await page.route("**/broker/pair", route => route.fulfill({ json: {
    account: { account_suffix: "11223344", workspace_suffix: "55667788" }, scope: "a".repeat(64),
    profiles: [
      { id: crypto.randomUUID(), name: "Design", isDefault: true, thisDevice: false },
      { id: crypto.randomUUID(), name: "Studio", isDefault: false, thisDevice: true },
    ],
  } }));
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Add an agent to a Cluster" });
  await panel.getByLabel("Managed agent").selectOption(selection.agent_ref);
  await panel.getByLabel("Cluster for registration").selectOption(selection.network_id);
  const name = panel.getByLabel("Agent name", { exact: true });
  const quote = panel.getByRole("button", { name: "Get registration quote" });
  await name.fill("Draft");
  await expect(quote).toBeEnabled();
  await panel.getByRole("button", { name: "Use my work name" }).click();
  await expect(panel.getByText(/default profile isn’t linked/)).toBeVisible();
  await expect(name).toHaveValue("");
  await expect(quote).toBeDisabled();
  const picker = panel.getByRole("combobox", { name: "Work profile", exact: true });
  await expect(picker.getByRole("option", { name: "Design" })).toHaveCount(0);
  await picker.selectOption({ label: "Studio" });
  await expect(name).toHaveValue("Studio");
  await expect(quote).toBeEnabled();
  await page.route("**/broker/quote", route => route.fulfill({
    status: 503, json: { error: "broker_network_unavailable" }
  }), { times: 1 });
  await quote.click();
  await expect(panel.getByRole("alert")).toContainText("Clusters service is unavailable");
  await expect(name).toHaveValue("Studio");
  await expect(quote).toBeEnabled();
  await panel.getByRole("button", { name: "Use another name" }).click();
  await expect(name).toHaveValue("Draft");
  expect(calls).toEqual([]);
});

test("opening Agents from a Cluster keeps both registration paths scoped without a charge", async ({ page }) => {
  const { calls, openTab } = await openNetwork(page);
  await page.getByRole("button", { name: "Labs", exact: true }).click();
  await openTab("Agents");
  const destination = page.getByLabel("Cluster for registration");
  await expect(destination).toHaveValue("alpha");
  await expect(destination).toBeDisabled();
  await expect(page.getByLabel("Public key", { exact: true })).toHaveCount(0);
  const help = page.getByText(/Keep private keys with the agent/);
  await expect(help).toBeHidden();
  await page.getByRole("button", { name: "Pair manually" }).click();
  await expect(help).toBeVisible();
  await expect(page.getByLabel("Destination Cluster").locator("option:checked")).toHaveText("Labs");
  const manual = page.getByLabel("Destination Cluster");
  await expect(manual).toHaveValue("alpha");
  await expect(manual).toBeDisabled();
  await page.evaluate(() => {
    const timeout = AbortSignal.timeout.bind(AbortSignal);
    AbortSignal.timeout = ms => {
      if (ms !== 20_000) return timeout(ms);
      const deadline = new AbortController();
      window.addEventListener("expire-registration", () => deadline.abort(), { once: true });
      return deadline.signal;
    };
  });
  let finish!: () => void;
  const held = new Promise<void>(resolve => { finish = resolve; });
  await page.route("**/v1/agent-network/agents", async route => {
    if (route.request().method() === "POST") {
      await held;
      return route.abort();
    }
    return route.fulfill({ json: { items: [] } });
  });
  for (const field of ["Agent id", "Display name", "Fingerprint sha256", "Capability digest", "Public key"]) {
    await page.getByRole("textbox", { name: field, exact: true }).fill("a".repeat(64));
  }
  const post = page.waitForRequest(req => req.url().endsWith("/agent-network/agents") && req.method() === "POST");
  await page.getByRole("button", { name: "Register securely" }).click();
  expect((await post).postDataJSON().network_id).toBe("alpha");
  const key = page.getByLabel("Public key", { exact: true });
  await expect(key).toBeDisabled();
  await expect(page.getByRole("button", { name: "Registering…", exact: true })).toBeDisabled();
  await page.evaluate(() => window.dispatchEvent(new Event("expire-registration")));
  await expect(key).toBeEnabled();
  finish();
  await expect(page.getByText(/Guard could not confirm registration/)).toBeVisible();
  await expect(key).toHaveValue("a".repeat(64));
  expect(calls).toEqual([]);
});

test("Swarm rechecks the run epoch before enrollment even when the name and ID match", async ({ page }) => {
  const { calls, restart } = await openNetwork(page);
  await page.goto("/swarm?agent=managed&guardDaemon=http://127.0.0.1:4175");
  const enroll = page.getByRole("button", { name: "Add to Cluster" });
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
    const enroll = page.getByRole("button", { name: "Add to Cluster" });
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

test("missing alpha access or unavailable service preserves the draft without another sign-in or purchase", async ({ page }) => {
  const { calls, openTab } = await openNetwork(page);
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Add an agent to a Cluster" });
  await panel.getByLabel("Managed agent").selectOption(selection.agent_ref);
  await panel.getByLabel("Cluster for registration").selectOption("alpha");
  await panel.getByLabel("Agent name").fill("Research");
  const quote = panel.getByRole("button", { name: "Get registration quote" });
  for (const [error, status, notice] of [
    ["alpha_capability_unavailable", 409, "isn’t available for this version of Guard"],
    ["alpha_capability_invalid", 503, "couldn’t verify online Clusters access"],
    ["broker_network_unavailable", 503, "Clusters service is unavailable"],
    ["broker_unavailable", 503, "Clusters service is unavailable"],
  ] as const) {
    await page.route("**/broker/quote", route => route.fulfill({ status, json: { error } }), { times: 1 });
    await quote.click();
    await expect(panel.getByRole("alert")).toContainText(notice);
    await expect(panel.getByRole("button", { name: "Continue with Guard Cloud" })).toHaveCount(0);
    await expect(panel.getByLabel("Agent name")).toHaveValue("Research");
    expect(calls).toEqual([]);
  }
  await quote.click();
  await expect(panel.getByRole("button", { name: "Register for 7 credits" })).toBeEnabled();
  expect(calls).toEqual([{ action: "quote", body: selection }]);
});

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
  const panel = page.getByRole("region", { name: "Add an agent to a Cluster" });
  const agent = panel.getByLabel("Managed agent");
  await agent.selectOption(selection.agent_ref);
  await panel.getByLabel("Cluster for registration").selectOption("alpha");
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
  const panel = page.getByRole("region", { name: "Add an agent to a Cluster" });
  await panel.getByLabel("Managed agent").selectOption(selection.agent_ref);
  await panel.getByLabel("Cluster for registration").selectOption("alpha");
  await panel.getByLabel("Agent name").fill("Research");
  await panel.getByRole("button", { name: "Get registration quote" }).click();
  const connect = panel.getByRole("button", { name: "Continue with Guard Cloud" });
  await connect.click();
  await expect(connect).toBeDisabled();
  decline();
  await expect(panel.getByRole("button", { name: "Retry connection" })).toBeEnabled();
  await expect(panel.getByLabel("Managed agent")).toHaveValue(selection.agent_ref);
  await expect(panel.getByLabel("Cluster for registration")).toHaveValue("alpha");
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
  const panel = page.getByRole("region", { name: "Add an agent to a Cluster" });
  const earlierReceipt = page.locator("details").filter({ has: page.getByText("Earlier registration saved on this device", { exact: true }) });
  await expect(earlierReceipt).toHaveCount(1);
  const reference = earlierReceipt.getByText("Registration ID " + runtimeId, { exact: true });
  await expect(reference).toHaveCount(1);
  await expect(reference).toBeHidden();
  await expect(page.getByText("Registration ID " + runtimeId, { exact: true }).filter({ visible: true })).toHaveCount(0);
  await earlierReceipt.getByText("Earlier registration saved on this device", { exact: true }).click();
  await expect(reference).toBeVisible();
  await expect(page.locator("body")).not.toContainText("Private old name");
  expect(await page.locator("input, textarea, select").evaluateAll((controls) =>
    controls.map((control) => (control as HTMLInputElement).value)
  )).not.toContain("Private old name");
  await earlierReceipt.getByRole("button", { name: "Check earlier registration" }).click();
  await expect(earlierReceipt.getByText("Earlier registration is pending.")).toBeVisible();
  await panel.getByLabel("Managed agent").selectOption(selection.agent_ref);
  await panel.getByLabel("Cluster for registration").selectOption("alpha");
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

test("a preview returned after leaving the tab cannot authorize a purchase", async ({ page }) => {
  const { calls, openTab } = await openNetwork(page);
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Add an agent to a Cluster" });
  await panel.getByLabel("Managed agent").selectOption(selection.agent_ref);
  await panel.getByLabel("Cluster for registration").selectOption("alpha");
  await panel.getByRole("textbox", { name: "Agent name" }).fill(confirmation.display_name);
  await page.route("**/broker/quote", async route => {
    await page.evaluate(() => {
      window.dispatchEvent(new Event("blur"));
      window.dispatchEvent(new Event("focus"));
    });
    await route.fallback();
  });
  const getQuote = panel.getByRole("button", { name: "Get registration quote" });
  await getQuote.click();
  await expect.poll(() => calls.length).toBe(1);
  await expect(getQuote).toBeEnabled();
  await expect(panel.getByText(/Bill Guard Cloud/)).toHaveCount(0);
});

test("focus rechecks an in-memory receipt when storage becomes unavailable", async ({ page }) => {
  await page.addInitScript(key => {
    const { getItem, setItem } = Storage.prototype;
    let blocked = false;
    Storage.prototype.setItem = function (k, value) {
      if (k === key && JSON.parse(value).runtime_id) blocked = true;
      if (k === key && blocked) throw new Error("unavailable");
      setItem.call(this, k, value);
    };
    Storage.prototype.getItem = function (k) {
      if (k === key && blocked) throw new Error("unavailable");
      return getItem.call(this, k);
    };
  }, storageKey);
  const { calls, panel } = await enrollFixture(page, "pending");
  await expect(panel.getByRole("alert")).toContainText("Keep this tab open");
  const verified = page.waitForResponse("**/broker/intent");
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await verified;
  await expect(panel.getByRole("alert")).toContainText("Keep this tab open");
  await panel.getByRole("button", { name: "Check registration", exact: true }).click();
  await expect(panel.getByText("Add credits to your Broker account.", { exact: false })).toBeVisible();
  expect(calls.map(call => call.action)).toEqual(["quote", "register", "registration"]);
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
  await page.getByRole("button", { name: "Join a Cluster", exact: true }).click();
  await page.getByText("Set up automatic updates with a pairing code (optional)").click();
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
