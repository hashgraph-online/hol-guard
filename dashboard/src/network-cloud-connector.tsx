import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { fetchWithGuardAuth, withLocalProtectionDeadline } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import {
  authorizeContextAgentSession,
  listContextAgentSessions,
  type ContextAgentSession,
  type ContextWorkspaceScope,
} from "./context-assistance/workspaces-api";
import { SettingsSaveProofModal, type SettingsSaveProofCredentials } from "./settings-save-proof-modal";

type Connection = { url: string; token: string };
export async function connectorStatus(
  network: string,
  device: string,
  scope: ContextWorkspaceScope,
  signal: AbortSignal,
) {
  const response = await fetchWithGuardAuth("/v1/agent-network/app-setup", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    signal,
    body: JSON.stringify({
      network_id: network,
      device_ref: device,
      app: scope.app,
      scope_id: scope.scope_id,
      action: "connector_status",
    }),
  });
  const result = await response.json();
  if (!response.ok || !["open", "closed"].includes(result.state)) throw new Error();
  return result as {
    state: "open" | "closed";
    session_id?: string;
    waiting?: boolean;
    discovery?: "waiting" | "initializing" | "tools_requested" | "setup_failed" | "conversation_missing";
  };
}

export type ChatSnapshot = {
  observedAt: number;
  status: Awaited<ReturnType<typeof connectorStatus>>;
  session?: ContextAgentSession;
};

export function CloudConnector({
  scope,
  name,
  network,
  device,
  gate,
  disabled,
  stopDisabled = disabled,
  onChange,
  onConnecting,
  inline: snapshot,
  skip,
}: {
  inline?: ChatSnapshot | null;
  skip?: { label: string; run: () => void };
  onChange?: () => void;
  onConnecting?: (active: boolean) => void;
  scope: ContextWorkspaceScope;
  name: string;
  network: string;
  device: string;
  gate: GuardApprovalGatePublicConfig | null;
  disabled: boolean;
  stopDisabled?: boolean;
}) {
  const inline = snapshot !== undefined;
  const [link, setLink] = useState<Connection>();
  const [busy, setBusy] = useState(false);
  const lastAction = useRef(-1);

  const [proof, setProof] = useState<"open" | "stop" | { session: string }>();
  const [open, setOpen] = useState<boolean>();
  const [pending, setPending] = useState<string>();
  const [paired, setPaired] = useState(false);
  const [waiting, setWaiting] = useState(false);
  const [discovery, setDiscovery] = useState<ChatSnapshot["status"]["discovery"] | "unconfirmed" | "wrong_project">();
  const [retrying, setRetrying] = useState(false);
  const [message, setMessage] = useState("");
  // A pending session or a one-time connector token belongs to this panel.
  const connecting = busy || !!proof || !!link || (open === true && !paired);
  useLayoutEffect(() => {
    if (!connecting || !onConnecting) return;
    onConnecting(true);
    return () => onConnecting(false);
  }, [connecting, onConnecting]);
  const title = open ? "Stop connection" : "Create private connection";
  const disconnectTitle = inline ? "Disconnect " + name : title;
  let actionTitle = title;
  if (typeof proof === "object") actionTitle = "Connect " + name;
  function showConnection({ status: result, session }: ChatSnapshot) {
    setRetrying(false);
    if (session?.phase === "authorized" && session.scope_id !== scope.scope_id) {
      setDiscovery("wrong_project");
    } else if (result.session_id && session?.phase !== "pending" && session?.phase !== "authorized") {
      setDiscovery("unconfirmed");
    } else {
      setDiscovery(result.discovery);
    }
    setWaiting(result.waiting === true);
    setOpen(result.state === "open");
    setPending(result.state === "open" && session?.phase === "pending" ? session.session_id : undefined);
    setPaired(result.state === "open" && session?.phase === "authorized" && session.scope_id === scope.scope_id);
    if (result.state === "closed" || result.session_id) setLink(undefined);
  }
  // The composer already checks the whole team together before enabling Send.
  useEffect(() => {
    if (!snapshot || busy || proof || snapshot.observedAt <= lastAction.current) return;
    showConnection(snapshot);
  }, [snapshot]);
  useEffect(() => {
    if (inline || busy || proof) return;
    const controller = new AbortController();
    let timer: number;
    async function check() {
      try {
        const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10000)]);
        const started = performance.now();
        const result = await connectorStatus(network, device, scope, signal);
        const session = result.session_id
          ? (await listContextAgentSessions(signal)).find(
              (s) => s.session_id === result.session_id && s.expires_in_seconds > 0,
            )
          : undefined;
        if (controller.signal.aborted) return;
        showConnection({ status: result, session, observedAt: started });
        if (result.state === "closed") return;
        timer = window.setTimeout(check, 2000);
      } catch {
        if (controller.signal.aborted) return;
        setPending(undefined);
        setPaired(false);
        setRetrying(true);
        timer = window.setTimeout(check, 5000);
      }
    }
    void check();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [busy, proof, network, device, scope.app, scope.scope_id, inline]);
  function start(action: NonNullable<typeof proof>) {
    if (gate?.enabled) setProof(action);
    else void change(action);
  }
  async function change(action: NonNullable<typeof proof>, credentials?: SettingsSaveProofCredentials) {
    if (busy || (action === "stop" ? stopDisabled : disabled)) return;
    setBusy(true);
    setMessage("");
    try {
      if (typeof action === "object") {
        await authorizeContextAgentSession(action.session, scope.scope_id, credentials);
        setDiscovery("unconfirmed");
        setPending(undefined);
        onChange?.();
        return;
      }
      const { response, result } = await withLocalProtectionDeadline(
        async (signal, deadline) => {
          const response = await fetchWithGuardAuth(
            "/v1/agent-network/app-setup",
            {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              signal,
              body: JSON.stringify({
                network_id: network,
                device_ref: device,
                app: scope.app,
                scope_id: scope.scope_id,
                action: {
                  stop: "close_connector",
                  open: "open_connector",
                }[action],
                approval_password: credentials?.currentPassword,
                approval_totp_code: credentials?.totpCode,
              }),
            },
            { onPending: deadline.pause, onApproved: deadline.restart },
          );
          return { response, result: await response.json() };
        },
        20000,
        "Guard couldn’t confirm the connection.",
      );
      if (response.status === 409 && result.state === "open") {
        setOpen(true);
        return;
      }
      if (!response.ok) throw new Error();
      if (action === "stop" && result.state === "closed") {
        setOpen(false);
        setPending(undefined);
        setPaired(false);
        setLink(undefined);
        setMessage("Disconnected.");
        onChange?.();
      } else if (
        action === "open" &&
        result.state === "waiting" &&
        /^http:\/\/127\.0\.0\.1:\d+\/mcp$/.test(result.url) &&
        /^[a-f0-9]{64}$/.test(result.token)
      ) {
        setDiscovery("waiting");
        setLink({ url: result.url, token: result.token });
        setOpen(true);
      } else throw new Error();
    } catch {
      setMessage("Guard couldn’t confirm this change. Check your project access and try again.");
    } finally {
      lastAction.current = performance.now();
      setBusy(false);
      setProof(undefined);
    }
  }
  async function copy(value: string, label: string) {
    try {
      await navigator.clipboard.writeText(value);
      setMessage(label + " copied.");
    } catch {
      setMessage("Clipboard unavailable. Allow clipboard access in this browser and try again.");
    }
  }
  function setupMessage() {
    switch (discovery) {
      case "wrong_project":
        return `${name} connected to a different project. Disconnect it and choose this project when reconnecting.`;
      case "conversation_missing":
        return "Guard couldn’t tell which Grok chat asked for access. Nothing was shared. Disconnect and use a connector that identifies the chat. Your draft stays here.";
      case "setup_failed":
        return `Guard couldn’t start a connection for ${name}. Disconnect it and try again. Your draft stays here.`;
      case "unconfirmed":
        return `Checking project access. If this continues, disconnect ${name} and try again. Your draft stays here.`;
      case "tools_requested":
        return `Ask ${name} to check Guard for work. When it requests access, you can review it here.`;
      case "initializing":
        return `The connector reached Guard. Finish setup in ${name}, then ask it to check Guard for work.`;
      default:
        if (link) return "Waiting for the connector. Use the details below in your trusted connector settings.";
        return "Waiting for the connector. If you lost the setup details, stop this connection and create a new one.";
    }
  }
  const confirm = proof && (
    <SettingsSaveProofModal
      open
      mode="verify-save"
      gate={gate}
      title={actionTitle}
      detail={name + " on this Mac"}
      confirmLabel={actionTitle}
      pending={busy}
      error={null}
      onCancel={() => setProof(undefined)}
      onConfirm={(credentials) => void change(proof, credentials)}
    />
  );
  return (
    <div
      className={inline
        ? "grid min-w-0 content-start gap-2 break-words text-sm"
        : "grid gap-3 rounded-xl border border-blue-200 bg-white p-4 text-sm"}
    >
      {!inline && <h4 className="font-semibold">{name} · Memory on this Mac</h4>}
      {!open && (
        <>
          {open === false && <p>{name} has no live chat connected for this project. A linked inbox can still receive questions without an open chat.</p>}
          {skip && open === false && snapshot?.status.state === "closed" && (
            <ActionButton variant="quiet" disabled={disabled || busy || !!proof} onClick={skip.run}>
              {skip.label}
            </ActionButton>
          )}
        </>
      )}
      {retrying && <p role="status">Guard couldn’t check the connection. Trying again…</p>}
      {snapshot === null ? (
        <p role="status">Checking the connection to {name}…</p>
      ) : paired && (
        <p role="status">
          {waiting ? name + " is ready." : "Waiting for " + name + " to check in."}
        </p>
      )}
      {snapshot !== null && pending && (
        <div className="space-y-2">
          <p>
            Approve only if your connector shows this session ID
            <strong className="block break-all font-mono">{pending}</strong>.
          </p>
          <p>The connector can pick up the assigned request, selected note and earlier answers, then send a reply to the group.</p>
          <ActionButton disabled={disabled || busy || snapshot === null} onClick={() => start({ session: pending })}>
            Connect {name}
          </ActionButton>
        </div>
      )}
      {snapshot !== null && !retrying && open && !pending && !paired && (
        <p role="status">{setupMessage()}</p>
      )}
      {link && (
        <details open={!discovery || discovery === "waiting"}>
          <summary className="cursor-pointer py-2">Connection details</summary>
          <ol className="list-decimal space-y-3 pl-5">
            <li>
              Name the connector Guard. Use this address <code className="break-all">{link.url}</code>
              <div>
                <ActionButton variant="outline" onClick={() => void copy(link.url, "Address")}>
                  Copy address
                </ActionButton>
              </div>
            </li>
            <li>
              Add a header named <code>Authorization</code>. Paste the private value only into that header.
              Never put it in a chat.
              <div>
                <ActionButton
                  variant="outline"
                  onClick={() => void copy("Bearer " + link.token, "Private value")}
                >
                  Copy private value
                </ActionButton>
              </div>
            </li>
            <li>Call get_context_status from your {scope.app === "grok-bot" ? "Grok adapter" : "local client"}, then confirm the session here.</li>
          </ol>
        </details>
      )}
      {open && (
          <ActionButton type="button" variant="outline" disabled={stopDisabled || busy} onClick={() => start("stop")}>
          {busy ? "Working…" : disconnectTitle}
        </ActionButton>
      )}
      {open === false && (
        <details>
          <summary className="cursor-pointer py-2">Advanced · {scope.app === "grok-bot" ? "Grok adapter" : "Use a local connector"}</summary>
          {scope.app === "grok-bot" ? (
            <p>Requires a trusted adapter that forwards Grok’s conversation ID on every tool call
              (<code>_meta["gen_ai.conversation.id"]</code>). A standard MCP client won’t connect.
              This won’t start Grok.</p>
          ) : (
            <p>For a trusted local MCP client only. This won’t start the cloud app.</p>
          )}
          <ActionButton disabled={disabled || busy || open === undefined} onClick={() => start("open")}>
            {title}
          </ActionButton>
        </details>
      )}
      {message && <p role="status">{message}</p>}
      {confirm}
    </div>
  );
}
