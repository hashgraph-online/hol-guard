import type { Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { defaultSettingsPayload, emptyInventoryPayload, emptyPoliciesPayload, emptyReceiptsPayload, freeStateSnapshot } from "./fixture-states";

const ready = JSON.parse(readFileSync(new URL("../src/context-assistance/fixtures/intent-state.json", import.meta.url), "utf8")).native_test.ready_observation;
const installation = { runtime_id: "builtin", qualification: "guard_builtin", python_version: null, platform: "darwin-arm64",
  worker_fingerprint: ready.runtime.worker_fingerprint, sdk_version: "0.14.2", core_version: "0.14.2", build_id: null,
  adapter_id: "guard-cigar-builtin-v1", adapter_revision: 1, managed: false, builtin: true };

export type Call = { path: string; method: string; body: any };

function savedDiagnostic(savedEnabled: boolean, resting: boolean) {
  if (!savedEnabled) return null;
  return resting ? "runtime_resting" : "runtime_not_verified";
}

export async function fixture(page: Page, registered = true, savedEnabled = false, documents = false, resting = false, pairing = false,
  limit = ready.preferences.limits.max_active_workspaces) {
  const calls: Call[] = [];
  const sources = { ...ready.preferences.sources, ...(documents ? { workspace_documents: true, source_set_id: "selected-workspaces" } : {}) };
  let status = { ...ready, availability: savedEnabled ? "unavailable" : "off", requested_enabled: savedEnabled, effective_enabled: false,
    runtime: null, last_check: null, diagnostic: savedDiagnostic(savedEnabled, resting), job: null, qualification: null,
    preferences: { ...ready.preferences, sources, enabled: savedEnabled, runtime_id: savedEnabled ? installation.runtime_id : "" },
    effective_preferences: { ...ready.effective_preferences, sources, enabled: savedEnabled, runtime_id: savedEnabled ? installation.runtime_id : "" },
    installation_options: null };
  if (pairing) {
    const preferences = { ...status.preferences, limits: { ...status.preferences.limits, max_active_workspaces: limit },
      features: { ...ready.preferences.features, agent_context: true, shared_agents: true } };
    status = { ...status, availability: "ready", effective_enabled: true, diagnostic: null, runtime: { ...ready.runtime, shared_compile_verified: true },
      preferences, effective_preferences: preferences };
  }
  let settings = { ...defaultSettingsPayload, settings: { ...defaultSettingsPayload.settings,
    context_assistance: status.preferences, context_assistance_requested: status.preferences,
    approval_gate: { enabled: true, configured: true, cooldown_seconds: 0, cooldown_active: false,
      cooldown_expires_at: null, locked_until: null, fail_closed: false, strict_all_decisions: false,
      totp_enabled: false, totp_pending: false } } };
  await page.route("**/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    const body = request.postDataJSON();
    calls.push({ path, method: request.method(), body });
    let result: unknown = {};
    const versions = (value: unknown) => ({ schema: "guard-cigar-versions-result.v1", result: value, state: status });
    if (path.endsWith("/initialize")) result = { auth_token: "e2e-cigar-session" };
    else if (path === "/v1/runtime") result = freeStateSnapshot;
    else if (path === "/v1/requests") result = { items: [], next_cursor: null, total_pending_count: 0, total_count: 0, status: "pending" };
    else if (path === "/v1/receipts") result = emptyReceiptsPayload;
    else if (path === "/v1/policy") result = emptyPoliciesPayload;
    else if (path === "/v1/inventory") result = emptyInventoryPayload;
    else if (path === "/v1/settings") {
      if (request.method() === "POST") {
        settings = { ...settings, settings: { ...settings.settings, ...body.settings } };
        settings.settings.context_assistance_requested = settings.settings.context_assistance;
        status = { ...status, preferences: settings.settings.context_assistance,
          effective_preferences: settings.settings.context_assistance,
          requested_enabled: settings.settings.context_assistance.enabled,
          availability: settings.settings.context_assistance.enabled ? "unavailable" : "off",
          diagnostic: settings.settings.context_assistance.enabled ? "runtime_not_verified" : null };
      }
      result = settings;
    } else if (path === "/v1/context-assistance/jobs") result = versions({ jobs: [] });
    else if (path === "/v1/context-assistance/installations") result = { ...status, installation_options: registered ? [installation] : [] };
    else if (path === "/v1/context-assistance") result = status;
    else if (path === "/v1/context-assistance/activate") {
      status = { ...status, availability: "ready", effective_enabled: true, runtime: ready.runtime,
        diagnostic: null, qualification: "local_candidate" };
      result = status;
    } else if (path === "/v1/context-assistance/stop") {
      status = { ...status, availability: "off", effective_enabled: false, requested_enabled: false,
        runtime: null, diagnostic: null, preferences: { ...status.preferences, enabled: false },
        effective_preferences: { ...status.effective_preferences, enabled: false } };
      settings = { ...settings, settings: { ...settings.settings, context_assistance: status.preferences } };
      result = status;
    } else if (path === "/v1/context-assistance/folders") result = folderListing(body);
    else if (path === "/v1/context-assistance/workspace-grant" && body.input.action === "grant") {
      const sources = (body.input.sources as string[]).map((file, index) => ({ source_id: "source:" + index, path: file, sha256: "b".repeat(64), documents: 1 }));
      result = { schema: "guard-cigar-workspace-result.v1", data_role: true, result: { scope_id: "scope:my-app", workspace: body.input.workspace,
        app: body.input.app, policy_revision: "a".repeat(64), retained_contexts: 0, revoked: false, sources } };
    } else if (path === "/v1/context-assistance/workspace-grant" && body.input.action === "authorize_agent") {
      result = { schema: "guard-cigar-workspace-result.v1", data_role: true, result: { scope_id: body.input.scope_id } };
    } else if (path === "/v1/context-assistance/workspace" && body.input.action === "list") {
      result = { schema: "guard-cigar-workspace-result.v1", data_role: true, result: { scopes: [] } };
    }
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(result) });
  });
  return calls;
}

const home = "/Users/you";
const place = (label: string, path: string, kind = "folder") => ({ label, path, kind });
function folderListing(body: { mode?: string; path?: string }) {
  const base = { schema: "guard-context-folders.v1", home, separator: "/", truncated: false,
    places: [place("Home", home, "home"), place("Projects", home + "/Projects")], roots: [{ label: "This computer", path: "/" }] };
  if (body.mode === "files") return { schema: "guard-context-folders.v1", mode: "files", workspace: home + "/Projects/my-app", path: body.path ?? "",
    entries: body.path ? [] : [{ name: "docs", relative: "docs" }], max_file_bytes: 65536, truncated: false,
    suggested: body.path ? [] : [{ relative: "README.md", size: 2048 }, { relative: "AGENTS.md", size: 900 }],
    files: body.path === "docs" ? [{ name: "design.md", relative: "docs/design.md", size: 3000, available: true, reason: null }]
      : [{ name: "AGENTS.md", relative: "AGENTS.md", size: 900, available: true, reason: null },
        { name: "logo.png", relative: "logo.png", size: 4000, available: false, reason: "not_text" },
        { name: "README.md", relative: "README.md", size: 2048, available: true, reason: null }] };
  const path = body.path ?? home;
  const children: Record<string, { name: string; path: string; project: boolean }[]> = {
    [home]: [{ name: "Documents", path: home + "/Documents", project: false }, { name: "Projects", path: home + "/Projects", project: false }],
    [home + "/Projects"]: [{ name: "my-app", path: home + "/Projects/my-app", project: true }, { name: "notes", path: home + "/Projects/notes", project: false }],
  };
  const parent = path === "/" ? null : path.slice(0, path.lastIndexOf("/")) || "/";
  return { ...base, mode: "folders", path, name: path.split("/").pop() || "/", parent, project: path.endsWith("my-app"), entries: children[path] ?? [] };
}
