import { expect, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { defaultSettingsPayload } from "./fixture-states";
import { openNetwork } from "./network-enrollment-fixtures";

export const DAEMON = "guardDaemon=http://127.0.0.1:4175";
export const device = "device:" + "a".repeat(64);
export const starter = "/home/example/Guard Cluster";
export const password = "fixture valid";
export type Ask = { state: "on" | "off" | "another_cluster"; apps?: string[]; paused?: boolean };
type Reply = { app: string; text: string };
const revision = (n: number) => String(n).repeat(64);

/** A Guard with its notes on, two apps it can start and no Cluster yet. */
export async function firstRun(page: Page, options: { gated?: boolean; cluster?: boolean; apps?: string[]; joined?: string[]; ask?: Ask; used?: string[]; busy?: number } = {}) {
  await openNetwork(page);
  const ready = JSON.parse(readFileSync(new URL("../src/context-assistance/fixtures/intent-state.json", import.meta.url), "utf8")).native_test.ready_observation;
  const preferences = { ...ready.preferences, features: { ...ready.preferences.features, agent_context: true, shared_agents: true },
    storage: { ...ready.preferences.storage, mode: "sqlite" }, limits: { ...ready.preferences.limits, max_active_workspaces: 2 } };
  const made = { clusters: options.cluster ? 1 : 0, creates: 0, apps: [...options.joined ?? []], grants: [...options.joined ?? []], settings: options.ask?.state === "on" ? [...options.joined ?? []] : [] as string[],
    ask: options.ask ?? { state: "off" } as Ask, allowed: [] as Record<string, unknown>[], fromApp: false, questions: [] as Record<string, unknown>[],
    replies: [] as Reply[], ended: false, earlier: [] as { message: unknown; replies: Reply[] }[] };
  const thread = () => {
    const question = made.questions.at(-1);
    if (!question) return null;
    const participants = (question.participants as string[][]).map(([session]) => session.replace("start:", ""));
    const done = made.replies.length === participants.length;
    return { thread_id: "thread-" + made.questions.length, ...(made.earlier.length ? { earlier: made.earlier } : {}),
      ...(done || (made.ended && made.earlier.length) ? { follow_up_scopes: participants.map(app => "scope-" + app) } : {}), message: question.message, participants, folders: participants.map(() => starter),
      replies: made.replies, ...(made.fromApp ? { from_app: true } : {}), next: participants[made.replies.length] ?? null, requested: true, ...(made.ended ? { ended: true } : {}) };
  };
  const hold = { allow: undefined as Promise<void> | undefined, read: undefined as Promise<void> | undefined, roster: undefined as Promise<void> | undefined, failAllow: false, loseCreate: false, loseSave: false, statusDown: false, projectsDown: false, checksDown: false as boolean | "unavailable", askDown: false, settings: 0, unsafe: [] as string[] };
  let saved = { revision: revision(0), message: "", unconfirmed: false };
  const result = (value: unknown) => ({ json: { schema: "guard-cigar-workspace-result.v1", data_role: true, result: value } });
  const scope = (app: string) => ({ workspace: starter, app, scope_id: "scope-" + app, sources: [], policy_revision: "f".repeat(64),
    sharing: { mode: "shared_broker", client_lease_seconds: 300, notes: { read: true, propose: true, documents: 0, revision: null } },
    network_context_admission: true, revoked: false, retained_contexts: 0 });
  await page.route("**/v1/settings", route => hold.settings && route.request().method() === "POST"
    ? route.fulfill({ status: hold.settings, json: { error: "daemon_busy" } }) : options.gated && route.request().method() === "POST" && route.request().postDataJSON().approval_password !== password
    ? route.fulfill({ status: 403, json: { error: "approval_gate_denied" } }) : route.fulfill({ json: { ...defaultSettingsPayload, settings: {
    ...defaultSettingsPayload.settings, network_alpha_eligible: true, experimental_agent_networks_enabled: true,
    context_assistance: preferences, context_assistance_requested: preferences,
    ...(options.gated ? { approval_gate: { enabled: true, configured: true, cooldown_seconds: 0, totp_enabled: false } } : {}),
  } } }));
  const state = { ...ready, preferences, effective_preferences: preferences, capabilities: { shared_agents: true, private_persistence: true },
    runtime: { ...ready.runtime, shared_compile_verified: true, persistence_compile_verified: true }, installation_options: [] };
  await page.route(/\/v1\/context-assistance(?:\/installations)?$/, route => route.fulfill({ json: state }));
  await page.route("**/v1/context-assistance/jobs", route => route.fulfill({ json: {
    schema: "guard-cigar-versions-result.v1", result: { jobs: [] }, state,
  } }));
  await page.route("**/v1/context-assistance/folders", route => route.fulfill({ json: {
    schema: "guard-context-folders.v1", path: "/home/example", home: "/home/example", parent: "/home", name: "example", starter,
    separator: "/", project: false, places: [], roots: [], entries: [], truncated: false,
  } }));
  await page.route("**/v1/context-assistance/workspace-access", route => {
    const { action, update } = route.request().postDataJSON().input;
    if (action === "stop_cluster_ask") {
      made.ask = { state: "off" };
      return route.fulfill(result(made.ask));
    }
    if (update) saved = { ...saved, revision: revision(1), message: update.message };
    return route.fulfill(result(saved));
  });
  await page.route("**/v1/context-assistance/workspace", async route => {
    const { action } = route.request().postDataJSON().input;
    if (action === "cluster_thread") await hold.read;
    if (action === "cluster_thread") return route.fulfill(result({ thread: thread() }));
    if (action === "cluster_ask" && hold.askDown) return route.fulfill({ status: 503, json: { code: "native_context_assistance_unavailable" } });
    if (action === "cluster_ask") return route.fulfill(result(made.ask));
    if (hold.projectsDown) return route.abort();
    return route.fulfill(result({ agent_sessions: [], proposals: [], scopes: [...made.grants.map(scope),
      ...Array.from({ length: options.busy ?? 0 }, (_, index) => ({ ...scope("codex"), workspace: "/home/example/project-" + index, scope_id: "scope-busy-" + index }))] }));
  });
  await page.route("**/v1/context-assistance/workspace-grant", async route => {
    const { input, approval_password } = route.request().postDataJSON();
    if (options.gated && approval_password !== password) {
      return route.fulfill({ status: 403, json: { error: "approval_gate_denied", message: "Try your approval again." } });
    }
    if (input.action === "allow_cluster_ask") {
      await hold.allow;
      if (hold.failAllow) return route.fulfill({ status: 409, json: { code: "context_stale" } });
      made.allowed.push(input);
      made.ask = { state: "on", apps: input.apps };
      return route.fulfill(result(made.ask));
    }
    if (input.action !== "start_cluster_thread") {
      expect(input).toMatchObject({ workspace: starter });
      made.grants.push(...input.apps);
      return route.fulfill(result({ scopes: input.apps.map(scope) }));
    }
    const last = made.questions.at(-1);
    if (input.continues) expect(input.continues).toBe("thread-" + made.questions.length);
    made.earlier = input.continues ? made.ended ? made.earlier : [...made.earlier, { message: last?.message, replies: made.replies }] : [];
    made.replies = [];
    made.ended = false;
    made.questions.push(input);
    saved = { revision: revision(2), message: "", unconfirmed: false };
    return route.fulfill(result({ thread: thread() }));
  });
  await page.route("**/v1/agent-network/networks", route => {
    made.creates++;
    if (hold.loseCreate) return route.abort();
    made.clusters++;
    return route.fulfill({ status: 201, json: { network_id: "home", display_name: "My Cluster" } });
  });
  await page.route("**/v1/agent-network/status", route => hold.statusDown ? route.abort() : route.fulfill({ json: {
    enabled: true, enrollment_auth: "cloud_dpop_v1", enrollment_available: false, networks: made.clusters,
    startable_apps: options.apps ?? ["codex", "omp"], ...(options.used ? { used_apps: options.used } : {}),
    local_networks: made.clusters ? [{ network_id: "home", display_name: "My Cluster", can_invite: true, mls_epoch: 1, device_enrollment_ref: device,
      local_app_setup: true, can_start_codex: true, can_start_omp: true }] : [],
  } }));
  const item = (app: string) => ({ network_id: "home", agent_id: "local-" + app, state: "local", provider: app, display_name: "This device", fingerprint_prefix: "" });
  await page.route("**/v1/agent-network/agents", async route => {
    if (route.request().method() !== "POST") await hold.roster;
    if (route.request().method() !== "POST") return route.fulfill({ json: { items: made.apps.map(item), recovery_required: false } });
    const app = route.request().postDataJSON().local_app;
    made.apps.push(app);
    return route.fulfill({ status: 201, json: item(app) });
  });
  let reviewing: string | undefined;
  await page.route("**/v1/agent-network/app-setup", route => {
    const { action, app, review_id, approval_password, network_id, device_ref } = route.request().postDataJSON();
    expect({ network_id, device_ref }).toEqual({ network_id: "home", device_ref: device });
    if (action === "check" && hold.checksDown === "unavailable") return route.fulfill({ status: 409, json: { error: "app_setup_unavailable" } });
    if (action === "check" && hold.checksDown) return route.fulfill({ status: 503, json: {} });
    if (action === "check") return route.fulfill({ json: { state: made.settings.includes(app) ? "configured" : "not_added" } });
    if (action === "preview") {
      if (hold.unsafe.includes(app)) return route.fulfill({ json: { state: "check_settings" } });
      if (made.settings.includes(app)) return route.fulfill({ json: { state: "configured" } });
      // Only one review can be open at a time.
      expect(reviewing).toBeUndefined();
      reviewing = app;
      return route.fulfill({ json: { state: "review", review_id: "review-" + app } });
    }
    expect(review_id).toBe("review-" + reviewing);
    if (options.gated && approval_password !== password) return route.fulfill({ status: 403, json: { state: "approval_failed" } });
    reviewing = undefined;
    made.settings.push(app);
    return hold.loseSave ? route.abort() : route.fulfill({ json: { state: "saved" } });
  });
  await page.goto(`/clusters${options.cluster ? "/home" : ""}?${DAEMON}`);
  return { made, hold, connect: page.getByRole("button", { name: "Connect my apps" }) };
}

export const ready = { cluster: true, joined: ["codex", "omp"], ask: { state: "on", apps: ["codex", "omp"] } as Ask };
export const asked = (message: string) => ({ message, participants: [["start:codex", "scope-codex"], ["start:omp", "scope-omp"]] });
