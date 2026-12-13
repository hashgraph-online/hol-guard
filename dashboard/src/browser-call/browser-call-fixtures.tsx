import { renderToStaticMarkup } from "react-dom/server";
import type { GuardActionEnvelope, GuardApprovalRequest, GuardBrowserCardV1 } from "../guard-types";
import { PrimaryActionCard } from "../review-states";

/** Shared builders for the browser approval card tests. */
export function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(message);
  }
}

function envelope(tool: string, toolInput: unknown): GuardActionEnvelope {
  const toolName = `mcp__example-pilot__${tool}`;
  return {
    schema_version: 1,
    action_id: "act-browser",
    harness: "claude-code",
    event_name: "PreToolUse",
    action_type: "mcp_tool",
    workspace: "/workspace/project",
    workspace_hash: null,
    tool_name: toolName,
    command: null,
    prompt_excerpt: null,
    prompt_text: null,
    target_paths: [],
    network_hosts: [],
    mcp_server: "example-pilot",
    mcp_tool: tool,
    package_manager: null,
    package_name: null,
    script_name: null,
    raw_payload_redacted: { hook_event_name: "PreToolUse", tool_name: toolName, tool_input: toolInput },
  };
}

export function card(overrides: Partial<GuardBrowserCardV1>): GuardBrowserCardV1 {
  return {
    headline: "Claude Code wants to open shop.example.test",
    verb: "navigate",
    site: { origin: "https://shop.example.test", first_visit_in_task: false, left_granted_site: false },
    profile_line: "isolated",
    detail: { element_preview: null, input_kind: null, input_length: null, input_masked: false },
    risk_chips: [],
    provider_findings: [],
    choices: ["allow_once", "always_allow", "deny"],
    steps: [],
    ...overrides,
  };
}

export function item(tool: string, input: unknown, browserCard: GuardBrowserCardV1 | null): GuardApprovalRequest {
  const env = envelope(tool, input);
  return {
    request_id: "request-browser-card",
    harness: "claude-code",
    artifact_id: `tool:${env.tool_name}`,
    artifact_name: env.tool_name ?? "tool",
    artifact_type: "tool_call",
    artifact_hash: "sha256-browser",
    publisher: null,
    policy_action: "require-reapproval",
    recommended_scope: "artifact",
    changed_fields: ["runtime_tool_call"],
    source_scope: "project",
    config_path: "./mcp.json",
    launch_target: env.tool_name ?? "tool",
    transport: "stdio",
    review_command: "hol-guard approvals approve request-browser-card",
    approval_url: "http://127.0.0.1:4781/approvals/request-browser-card",
    status: "pending",
    resolution_action: null,
    resolution_scope: null,
    reason: null,
    created_at: "2026-11-26T12:00:00Z",
    resolved_at: null,
    action_envelope_json: env,
    browser_card: browserCard,
  };
}

export const render = (request: GuardApprovalRequest) => renderToStaticMarkup(PrimaryActionCard({ item: request }));
