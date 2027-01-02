import { useEffect, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { requestContextWorkspace, type ContextProof, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { ContextAssistanceApiError } from "./context-assistance/api";
import { sha256 } from "./network-digest";
import { withLocalProtectionDeadline, AgentNetworkContextApprovalStaleError, fetchSettings, submitAgentNetworkHookEffect, type AgentNetworkContextApproval } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { matchesNetwork } from "./network-note-draft";
import { InboxChecks } from "./network-profile-devices";
import { SettingsSaveProofModal } from "./settings-save-proof-modal";
import { useExpired } from "./network-transfer";

type Permission = {
  approvals: { binding: AgentNetworkContextApproval; status: { message_id: string } }[];
  expires_at: string;
};

// Keep a single attempt across view switches. Never retain the approval proof.
type Attempt = { id: string; coordinate: boolean; introduce: boolean; permission?: Permission; until: number; busy?: boolean; started?: boolean };
const attempts = new Map<string, Attempt>();
const storage = "guard-peer-attempts-v1";

// Restore only retry metadata. The server must verify the owner again on reload.
try {
  const rows: unknown = JSON.parse(sessionStorage.getItem(storage) ?? "[]");
  if (Array.isArray(rows)) for (const row of rows) {
    if (typeof row?.key === "string" && /^[a-f0-9]{64}$/.test(row.key) && typeof row.id === "string" &&
        /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(row.id) && typeof row.coordinate === "boolean" &&
        Number.isSafeInteger(row.until) && row.until > Date.now() && row.until <= Date.now() + 3600000) {
      attempts.set(row.key, { id: row.id, coordinate: row.coordinate, introduce: row.coordinate && row.introduce === true, until: row.until, started: true });
    }
  }
} catch { /* In-memory retries still work when browser storage is disabled. */ }

function remember() {
  const rows = Array.from(attempts, ([key, a]) => a.started && a.until > Date.now()
    ? { key, id: a.id, coordinate: a.coordinate, introduce: a.introduce, until: a.until } : null).filter(Boolean);
  try { sessionStorage.setItem(storage, JSON.stringify(rows)); } catch { /* Keep the in-memory attempt. */ }
}

function currentAttempt(key: string) {
  for (const [k, v] of attempts) if (v.until <= Date.now() && !v.busy) attempts.delete(k);
  return attempts.get(key);
}

type Props = {
  pairKey: string;
  network: string; epoch?: number | null; project?: ContextWorkspaceScope;
  routes: { key_id: string; uaid: string; local_label: string }[];
};

export function PeerPermission(props: Props) {
  const [key, setKey] = useState("");
  useEffect(() => {
    let active = true;
    sha256(new TextEncoder().encode(props.pairKey).buffer)
      .then(digest => { if (active) setKey(digest); })
      .catch(() => { if (active) setKey("failed"); });
    return () => { active = false; };
  }, [props.pairKey]);
  if (key === "failed") return <p role="alert">Couldn’t check previous invitations. Reopen Guard and try again.</p>;
  return key ? <PermissionForm {...props} pairKey={key} /> : null;
}

function PermissionForm({ network, epoch, project, routes, pairKey }: Props) {
  const scope = project?.scope_id;
  const [gate, setGate] = useState<GuardApprovalGatePublicConfig>();
  const [pending, setPending] = useState<Permission | undefined>(() => currentAttempt(pairKey)?.permission);
  const [coordinate, setCoordinate] = useState(() => currentAttempt(pairKey)?.coordinate ?? false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const active = useRef(true);
  useEffect(() => {
    active.current = true;
    return () => { active.current = false; };
  }, []);
  const retry = currentAttempt(pairKey);
  const expired = useExpired(retry?.until ?? Date.parse(pending?.expires_at ?? "")) && !!pending;
  const names = new Intl.ListFormat("en").format(routes.map(r => r.local_label));
  let detail = names + " can ask how work is going for one hour. Guard only passes a progress check and a short status, like “Working” or “Done”.";
  if (coordinate) {
    const scope = retry?.introduce === false
      ? "Only tasks shared with both agents are included. "
      : "They can ask if the other agent is available for a new task. Guard shares a task reference only. ";
    detail = names + " can check progress, ask for help and request a review for one hour. "
      + scope + "No chat text or files are sent.";
  }

  async function connect(proof?: ContextProof) {
    if (busy || !scope || epoch == null) return;
    let attempt = currentAttempt(pairKey);
    if (attempt?.busy) { setError("Still checking. Try again in a moment."); return; }
    if (retry?.id !== attempt?.id || (attempt && attempt.until <= Date.now())) {
      setGate(undefined);
      setCoordinate(attempt?.coordinate ?? false);
      setError("The invitation changed or expired. Review the permissions and try again.");
      return;
    }
    if (attempt && attempt.coordinate !== coordinate) { setCoordinate(attempt.coordinate); return; }
    if (!attempt) {
      attempt = { coordinate, introduce: coordinate && retry?.introduce !== false, id: crypto.randomUUID(), until: Date.now() + 3600000 };
      attempts.set(pairKey, attempt);
    }
    attempt.busy = true;
    setBusy(true);
    setError("");
    setStatus("");
    const previousSend = attempt.started;
    let permission = attempt.permission;
    try {
      if (!permission) {
        if (!proof) {
          const config = (await withLocalProtectionDeadline(
            signal => fetchSettings({ signal }), 12000, "Guard couldn’t load settings.",
          )).settings.approval_gate;
          if (config?.enabled) { setGate(config); return; }
        }
        if (!active.current) return;
        attempt.started = true;
        remember();
        const result = await requestContextWorkspace("workspace-grant", {
          action: "connect_cluster_peers", request_id: attempt.id, task_coordination: attempt.coordinate,
          ...(attempt.introduce ? { task_introductions: true } : {}),
          scope_id: scope, network_id: network, epoch, routes,
        }, proof);
        const approvals = result.approvals;
        if (!Array.isArray(approvals) || approvals.length !== 2 ||
            typeof result.expires_at !== "string" || !(Date.parse(result.expires_at) > Date.now()) ||
            !approvals.every((a, i) => matchesNetwork(a?.binding, network) &&
              a.binding.recipient_key_id === routes[i].key_id && typeof a.status?.message_id === "string")) {
          throw new Error();
        }
        permission = { approvals, expires_at: result.expires_at };
        attempt.permission = permission;
        attempt.until = Date.parse(permission.expires_at);
        remember();
        setGate(undefined);
      }
      if (!active.current) return;
      setPending(permission);
      const results = await Promise.allSettled(permission.approvals.map(async ({ binding, status }) => {
        const result = await withLocalProtectionDeadline(
          signal => submitAgentNetworkHookEffect({ effect: "Submit", binding }, signal),
          30000, "Guard couldn’t confirm delivery.",
        );
        if (!result || typeof result !== "object" || !("dispatch" in result) ||
            result.review.decision !== "allow" || result.dispatch?.message_id !== status.message_id ||
            result.dispatch.state === "expired") throw new Error();
        return result.dispatch.state;
      }));
      if (results.some(r => r.status === "rejected" && r.reason instanceof AgentNetworkContextApprovalStaleError)) {
        attempts.delete(pairKey);
        setPending(undefined);
        setError("Permission changed. Check both inboxes before sending a new invitation.");
        return;
      }
      if (results.some(r => r.status === "rejected")) throw new Error();
      setStatus(results.every(r => r.status === "fulfilled" && r.value === "peer_verified")
        ? "Both invitations arrived. Confirm the other agent in each private chat."
        : "Permissions sent. Each agent needs to check its inbox.");
    } catch (failure) {
      if (failure instanceof ContextAssistanceApiError) {
        // A refusal precedes grant creation. Preserve an earlier uncertain send.
        if (!permission && failure.code.includes("approval_gate")) attempt.started = previousSend;
        setError(failure.message);
        return;
      }
      setError(permission ? "Guard couldn’t confirm both deliveries. Retry to check the same permissions."
        : "Guard couldn’t confirm permission. Check the project and both agents, then try again.");
    } finally {
      attempt.busy = false;
      // Keep the request id only when the server may have received it.
      if (!attempt.started && attempts.get(pairKey) === attempt) attempts.delete(pairKey);
      remember();
      setBusy(false);
    }
  }

  let label = retry?.started && !pending ? "Retry invitations" : "Allow for one hour";
  if (pending && !expired) label = error ? "Retry delivery" : "Check delivery";
  if (busy) label = "Checking…";
  return <details className="rounded-xl border border-slate-200 px-3">
    <summary className="cursor-pointer py-3 font-medium">Let {names} ask each other</summary>
    <div className="space-y-2 pb-3">
      <p>{detail}</p>
      <label className="flex items-start gap-2">
        <input type="checkbox" className="mt-1" checked={coordinate}
          disabled={busy || !!gate || (!!pending && !expired) || !!retry}
          onChange={e => setCoordinate(e.target.checked)} />
        Also let them ask for help and reviews{retry?.introduce === false ? " on shared tasks" : ", including help with new tasks"}.
      </label>
      <p>Use two agents linked to your Guard account. They’ll see each other’s name. Your draft stays here.</p>
      <p>Send the invitations first, then confirm the other agent in each private chat.</p>
      {routes.map(route => <InboxChecks key={route.key_id} network={network} device={route.key_id} direct label={route.local_label} />)}
      {expired ? <p>Permission ended.</p> : pending && <p>Ends at {new Date(pending.expires_at).toLocaleTimeString()}.</p>}
      {status && !expired && <p role="status">{status}</p>}
      {error && <p role="alert">{error}</p>}
      {!scope && <p role="status">Choose a sending project above to allow direct questions.</p>}
      {scope && epoch == null && <p role="status">Waiting for Guard to verify both memberships.</p>}
      <ActionButton variant="outline" disabled={busy || !!gate || !scope || epoch == null} onClick={() => void connect()}>
        {label}
      </ActionButton>
    </div>
    {gate && project && <SettingsSaveProofModal open mode="verify-save" gate={gate}
      title="Allow direct questions" detail={detail + " This permission applies to " + project.workspace + " on this device."} confirmLabel="Allow for one hour"
      pending={busy} error={error || null} onCancel={() => { setGate(undefined); setError(""); }} onConfirm={proof => void connect(proof)} />}
  </details>;
}
