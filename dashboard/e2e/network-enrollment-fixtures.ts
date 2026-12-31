import { expect, type Page } from "@playwright/test";
import { defaultSettingsPayload, emptyInventoryPayload, emptyPoliciesPayload, emptyReceiptsPayload, freeStateSnapshot } from "./fixture-states";

export const intent_id = "f".repeat(64);
export const selection = { agent_ref: "sha256:" + "a".repeat(64), network_id: "alpha" };
export const runtimeId = "68294d43-217b-4e5b-8fac-1ef6759653a8";
export const uaid = "uaid:aid:fixture;uid=fixture;registry=hol;proto=a2a;nativeId=runtime%3Afixture";
export const storageKey = "guard-network-enrollment-confirmation-v2";
export function switchTabs(stayHidden: boolean | void = false) {
  Object.defineProperty(document, "hidden", { configurable: true, value: true });
  document.dispatchEvent(new Event("visibilitychange"));
  if (stayHidden) return;
  Reflect.deleteProperty(document, "hidden");
  document.dispatchEvent(new Event("visibilitychange"));
}

export async function mockConsent(page: Page) {
  await page.route("**/v1/cloud/connect", async route => {
    if (route.request().method() !== "POST") {
      return route.fulfill({ json: { connect_required: false, connect_flow: null } });
    }
    expect(route.request().postDataJSON()).toEqual({ network_enrollment: true });
    await page.evaluate(switchTabs);
    return route.fulfill({ status: 202, json: { connect_required: true, connect_flow: {
      purpose: "network_enrollment", state: "running", browser_opened: true,
      connect_url: "https://hol.org/guard/connect", poll_after_ms: 250,
      authorize_url: "https://hol.org/api/guard/oauth/authorize?network_enrollment=on",
    } } });
  });
}

export const profileRetries = [
  ["Refresh profiles", "network_authorization_unavailable"],
  ["Continue with Guard Cloud", "network_consent_required"],
  ["Check alpha access", "alpha_capability_invalid", "alpha_capability_unavailable"],
  ["Check availability", "broker_network_unavailable"],
  ["Check availability", "broker_unavailable"],
] as const;
export const confirmation = { intent_id,
  display_name: "Research agent",
  declared_provider: "other",
  quote_id: "6a370b6e-842b-40fe-9b76-2f1fa66c4132",
  accepted_fee_credits: 7,
};

type EnrollmentMode = "recover" | "refuse" | "stale" | "stale-pending" | "manual" | "pending" | "unsent";

export async function openNetwork(page: Page, mode: EnrollmentMode = "recover", secondTool?: string) {
  const calls: Array<{ action: string; body: unknown }> = [];
  let epoch = "one";
  let stopped = false;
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
      schema: "guard-swarm-snapshot.v1", epoch, observed_at_ms: 1,
      adapters: secondTool && secondTool !== "codex" ? [{ id: "codex", label: "Codex" }, { id: secondTool, label: "Claude Code" }]
        .map(tool => ({ ...tool, installed: true, launch_supported: true, detail: "" })) : [],
      discovery: { state: "ready", limited: false, detail: "" },
      agents: (secondTool ? ["managed", "observed", "second"] : ["managed", "observed"]).map(id => ({
        origin: id === "second" ? "managed" : id, id, label: secondTool === "codex" && id === "second" ? "LOCAL " : "Local",
        harness: id === "second" ? secondTool : "codex",
        agent_ref: id === "second" ? "sha256:" + "c".repeat(64) : epoch === "one" ? selection.agent_ref : "sha256:" + "b".repeat(64),
        state: stopped && id !== "observed" ? "stopped" : "running",
        workspace: null, task: "private", model: null, pid: null, activity: null, detail: "", started_at_ms: 1,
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
  await page.goto("/clusters?guardDaemon=http://127.0.0.1:4175");

  const openTab = (name: ClusterSection) => openSection(page, name);
  return { calls, openTab, releaseFirst, stopTools: () => { stopped = true; },
    restart: () => { stopped = false; epoch = "two"; } };
}

type ClusterSection = "Overview" | "Agents" | "Your Clusters" | "Work" | "History" | "Access" | "Context";

export function openSection(page: Page, name: ClusterSection) {
  return page.getByRole("navigation", { name: "Cluster sections" }).getByText(name, { exact: true }).click();
}

export async function openProfiles(page: Page) {
  await openSection(page, "Agents");
  return page.getByRole("region", { name: "Device profiles" });
}

export async function enrollFixture(page: Page, mode: EnrollmentMode = "recover") {
  const { calls, openTab, releaseFirst } = await openNetwork(page, mode);
  const panel = page.getByRole("region", { name: "Add an agent to a Cluster" });
  const readSaved = () => page.evaluate((key) => {
    const saved = sessionStorage.getItem(key);
    return saved === null ? null : JSON.parse(saved);
  }, storageKey);
  await openTab("Agents");
  await expect(panel.getByLabel("Broker API key")).toHaveCount(0);
  const agent = panel.getByLabel("Managed agent");
  await expect(agent.locator("option")).toHaveCount(2);
  await agent.selectOption(selection.agent_ref);
  await panel.getByLabel("Cluster for registration").selectOption("alpha");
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

export async function refreshRuntime(page: Page) {
  const response = page.waitForResponse(r => new URL(r.url()).pathname === "/v1/runtime");
  await page.clock.fastForward(12_100);
  await response;
}
