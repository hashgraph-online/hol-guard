import { r as reactExports, j as jsxRuntimeExports, A as ActionButton, I as listContextAgentSessions, S as SettingsSaveProofModal, E as fetchWithGuardAuth, h6 as authorizeContextAgentSession, h8 as withLocalProtectionDeadline } from "../guard-dashboard.js";
async function connectorStatus(network, device, scope, signal) {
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
      action: "connector_status"
    })
  });
  const result = await response.json();
  if (!response.ok || !["open", "closed"].includes(result.state)) throw new Error();
  return result;
}
function CloudConnector({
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
  skip
}) {
  const inline = snapshot !== void 0;
  const [link, setLink] = reactExports.useState();
  const [busy, setBusy] = reactExports.useState(false);
  const lastAction = reactExports.useRef(-1);
  const [proof, setProof] = reactExports.useState();
  const [open, setOpen] = reactExports.useState();
  const [pending, setPending] = reactExports.useState();
  const [paired, setPaired] = reactExports.useState(false);
  const [waiting, setWaiting] = reactExports.useState(false);
  const [discovery, setDiscovery] = reactExports.useState();
  const [retrying, setRetrying] = reactExports.useState(false);
  const [message, setMessage] = reactExports.useState("");
  const connecting = busy || !!proof || !!link || open === true && !paired;
  reactExports.useLayoutEffect(() => {
    if (!connecting || !onConnecting) return;
    onConnecting(true);
    return () => onConnecting(false);
  }, [connecting, onConnecting]);
  const title = open ? "Stop connection" : "Create private connection";
  const disconnectTitle = inline ? "Disconnect " + name : title;
  let actionTitle = title;
  if (typeof proof === "object") actionTitle = "Connect " + name;
  function showConnection({ status: result, session }) {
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
    setPending(result.state === "open" && session?.phase === "pending" ? session.session_id : void 0);
    setPaired(result.state === "open" && session?.phase === "authorized" && session.scope_id === scope.scope_id);
    if (result.state === "closed" || result.session_id) setLink(void 0);
  }
  reactExports.useEffect(() => {
    if (!snapshot || busy || proof || snapshot.observedAt <= lastAction.current) return;
    showConnection(snapshot);
  }, [snapshot]);
  reactExports.useEffect(() => {
    if (inline || busy || proof) return;
    const controller = new AbortController();
    let timer;
    async function check() {
      try {
        const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(1e4)]);
        const started = performance.now();
        const result = await connectorStatus(network, device, scope, signal);
        const session = result.session_id ? (await listContextAgentSessions(signal)).find(
          (s) => s.session_id === result.session_id && s.expires_in_seconds > 0
        ) : void 0;
        if (controller.signal.aborted) return;
        showConnection({ status: result, session, observedAt: started });
        if (result.state === "closed") return;
        timer = window.setTimeout(check, 2e3);
      } catch {
        if (controller.signal.aborted) return;
        setPending(void 0);
        setPaired(false);
        setRetrying(true);
        timer = window.setTimeout(check, 5e3);
      }
    }
    void check();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [busy, proof, network, device, scope.app, scope.scope_id, inline]);
  function start(action) {
    if (gate?.enabled) setProof(action);
    else void change(action);
  }
  async function change(action, credentials) {
    if (busy || (action === "stop" ? stopDisabled : disabled)) return;
    setBusy(true);
    setMessage("");
    try {
      if (typeof action === "object") {
        await authorizeContextAgentSession(action.session, scope.scope_id, credentials);
        setDiscovery("unconfirmed");
        setPending(void 0);
        onChange?.();
        return;
      }
      const { response, result } = await withLocalProtectionDeadline(
        async (signal, deadline) => {
          const response2 = await fetchWithGuardAuth(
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
                  open: "open_connector"
                }[action],
                approval_password: credentials?.currentPassword,
                approval_totp_code: credentials?.totpCode
              })
            },
            { onPending: deadline.pause, onApproved: deadline.restart }
          );
          return { response: response2, result: await response2.json() };
        },
        2e4,
        "Guard couldn’t confirm the connection."
      );
      if (response.status === 409 && result.state === "open") {
        setOpen(true);
        return;
      }
      if (!response.ok) throw new Error();
      if (action === "stop" && result.state === "closed") {
        setOpen(false);
        setPending(void 0);
        setPaired(false);
        setLink(void 0);
        setMessage("Disconnected.");
        onChange?.();
      } else if (action === "open" && result.state === "waiting" && /^http:\/\/127\.0\.0\.1:\d+\/mcp$/.test(result.url) && /^[a-f0-9]{64}$/.test(result.token)) {
        setDiscovery("waiting");
        setLink({ url: result.url, token: result.token });
        setOpen(true);
      } else throw new Error();
    } catch {
      setMessage("Guard couldn’t confirm this change. Check your project access and try again.");
    } finally {
      lastAction.current = performance.now();
      setBusy(false);
      setProof(void 0);
    }
  }
  async function copy(value, label) {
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
  const confirm = proof && /* @__PURE__ */ jsxRuntimeExports.jsx(
    SettingsSaveProofModal,
    {
      open: true,
      mode: "verify-save",
      gate,
      title: actionTitle,
      detail: name + " on this Mac",
      confirmLabel: actionTitle,
      pending: busy,
      error: null,
      onCancel: () => setProof(void 0),
      onConfirm: (credentials) => void change(proof, credentials)
    }
  );
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(
    "div",
    {
      className: inline ? "grid min-w-0 content-start gap-2 break-words text-sm" : "grid gap-3 rounded-xl border border-blue-200 bg-white p-4 text-sm",
      children: [
        !inline && /* @__PURE__ */ jsxRuntimeExports.jsxs("h4", { className: "font-semibold", children: [
          name,
          " · Memory on this Mac"
        ] }),
        !open && /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
          open === false && /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
            name,
            " has no live chat connected for this project. A linked inbox can still receive questions without an open chat."
          ] }),
          skip && open === false && snapshot?.status.state === "closed" && /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", disabled: disabled || busy || !!proof, onClick: skip.run, children: skip.label })
        ] }),
        retrying && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Guard couldn’t check the connection. Trying again…" }),
        snapshot === null ? /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "status", children: [
          "Checking the connection to ",
          name,
          "…"
        ] }) : paired && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: waiting ? name + " is ready." : "Waiting for " + name + " to check in." }),
        snapshot !== null && pending && /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
            "Approve only if your connector shows this session ID",
            /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { className: "block break-all font-mono", children: pending }),
            "."
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "The connector can pick up the assigned request, selected note and earlier answers, then send a reply to the group." }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs(ActionButton, { disabled: disabled || busy || snapshot === null, onClick: () => start({ session: pending }), children: [
            "Connect ",
            name
          ] })
        ] }),
        snapshot !== null && !retrying && open && !pending && !paired && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: setupMessage() }),
        link && /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { open: !discovery || discovery === "waiting", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("summary", { className: "cursor-pointer py-2", children: "Connection details" }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("ol", { className: "list-decimal space-y-3 pl-5", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { children: [
              "Name the connector Guard. Use this address ",
              /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "break-all", children: link.url }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("div", { children: /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "outline", onClick: () => void copy(link.url, "Address"), children: "Copy address" }) })
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { children: [
              "Add a header named ",
              /* @__PURE__ */ jsxRuntimeExports.jsx("code", { children: "Authorization" }),
              ". Paste the private value only into that header. Never put it in a chat.",
              /* @__PURE__ */ jsxRuntimeExports.jsx("div", { children: /* @__PURE__ */ jsxRuntimeExports.jsx(
                ActionButton,
                {
                  variant: "outline",
                  onClick: () => void copy("Bearer " + link.token, "Private value"),
                  children: "Copy private value"
                }
              ) })
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { children: [
              "Call get_context_status from your ",
              scope.app === "grok-bot" ? "Grok adapter" : "local client",
              ", then confirm the session here."
            ] })
          ] })
        ] }),
        open && /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { type: "button", variant: "outline", disabled: stopDisabled || busy, onClick: () => start("stop"), children: busy ? "Working…" : disconnectTitle }),
        open === false && /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("summary", { className: "cursor-pointer py-2", children: [
            "Advanced · ",
            scope.app === "grok-bot" ? "Grok adapter" : "Use a local connector"
          ] }),
          scope.app === "grok-bot" ? /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
            "Requires a trusted adapter that forwards Grok’s conversation ID on every tool call (",
            /* @__PURE__ */ jsxRuntimeExports.jsx("code", { children: '_meta["gen_ai.conversation.id"]' }),
            "). A standard MCP client won’t connect. This won’t start Grok."
          ] }) : /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "For a trusted local MCP client only. This won’t start the cloud app." }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: disabled || busy || open === void 0, onClick: () => start("open"), children: title })
        ] }),
        message && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: message }),
        confirm
      ]
    }
  );
}
export {
  CloudConnector as C,
  connectorStatus as c
};
