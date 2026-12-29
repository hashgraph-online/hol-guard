import type { ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import type { AgentNetworkContextApproval, NetworkSenderSelection } from "./guard-api";

export const noteByteLimit = 32 * 1024;
const relayContextByteLimit = 60 * 1024;
const encoder = new TextEncoder();

export function noteSize(text: string, sender?: NetworkSenderSelection) {
  const size = encoder.encode(text).length;
  if (size > noteByteLimit) return { size, fits: false };
  // Mirror context_documents.rs before adding the nonce, authentication tag
  // and base64 expansion. Only named notes use the signed profile wrapper.
  const documents = [{ id: "x".repeat(105), text, start_line: 1 }];
  const content = sender ? { sender_v1: { name: sender.name, profile_tag: "a".repeat(64) }, documents } : documents;
  const sealedBytes = encoder.encode(JSON.stringify(content)).length + 12 + 16;
  return { size, fits: Math.ceil(sealedBytes / 3) * 4 + 1024 <= relayContextByteLimit };
}

export function sameProject(scope: ContextWorkspaceScope, prior?: ContextWorkspaceScope) {
  return !!prior && scope.scope_id === prior.scope_id && scope.workspace === prior.workspace && scope.app === prior.app
    && scope.policy_revision === prior.policy_revision && scope.network_context_workspace_id === prior.network_context_workspace_id;
}

export function matchesNetwork(binding: unknown, networkId: string): binding is AgentNetworkContextApproval {
  const value = binding as Partial<AgentNetworkContextApproval> | null;
  return value?.network_id === networkId && typeof value.recipient_key_id === "string" &&
    !!value.recipient_key_id && typeof value.effect_digest === "string" && /^[a-f0-9]{64}$/.test(value.effect_digest);
}
