import { r as reactExports, o as fetchAgentNetworkStatus, p as fetchAgentNetworkContextProposals, q as fetchAgentNetworkAgents, s as fetchAgentNetworkAudit, t as fetchAgentNetworkRecovery, u as fetchAgentNetworkWork, j as jsxRuntimeExports, E as EmptyState, A as ActionButton, W as WorkspacePageHeader, B as Badge, v as HiMiniBeaker, w as HiMiniLockClosed, x as HiMiniShieldCheck, S as SectionLabel, y as updateAgentNetworkContextProposal, z as updateAgentNetworkWork, C as registerAgentNetworkAgent, D as updateAgentNetworkAgent, F as acknowledgeAgentNetworkRecovery, G as joinAgentNetwork, I as createAgentNetwork } from "../guard-dashboard.js";
import { Q as QRCode } from "./index-CXDYOyrv.js";
function NetworkWorkspace(props) {
  const [status, setStatus] = reactExports.useState(null);
  const [name, setName] = reactExports.useState("My Agent Network");
  const [open, setOpen] = reactExports.useState(false);
  const [message, setMessage] = reactExports.useState(null);
  const [proposals, setProposals] = reactExports.useState([]);
  const [workItems, setWorkItems] = reactExports.useState([]);
  const [agents, setAgents] = reactExports.useState([]);
  const [audit, setAudit] = reactExports.useState([]);
  const [recovery, setRecovery] = reactExports.useState(null);
  const [invite, setInvite] = reactExports.useState("");
  const [parsedInvite, setParsedInvite] = reactExports.useState(null);
  const [fingerprintConfirmed, setFingerprintConfirmed] = reactExports.useState(false);
  const collectionRequests = reactExports.useRef({ status: 0, proposals: 0, agents: 0, audit: 0, recovery: 0, work: 0 });
  const [registering, setRegistering] = reactExports.useState(false);
  const [agentForm, setAgentForm] = reactExports.useState({ agent_id: "", display_name: "", provider: "api", fingerprint_sha256: "", capability_digest: "", public_key: "" });
  const [createdNetwork, setCreatedNetwork] = reactExports.useState(null);
  const [activeTab, setActiveTab] = reactExports.useState("activity");
  const route = props.route ?? "/networks";
  let routeNetworkId = null;
  if (route.startsWith("/networks/")) {
    const encodedId = route.slice("/networks/".length);
    if (!["new", "join"].includes(encodedId)) {
      try {
        routeNetworkId = decodeURIComponent(encodedId);
      } catch {
        routeNetworkId = null;
      }
    }
  }
  reactExports.useEffect(() => {
    if (!props.alphaEligible || !props.enabled) return;
    const request = ++collectionRequests.current.status;
    void fetchAgentNetworkStatus().then((value) => {
      if (request === collectionRequests.current.status) setStatus(value);
    }).catch(() => setMessage("Guard could not read local Network state."));
  }, [props.alphaEligible, props.enabled]);
  reactExports.useEffect(() => {
    if (!props.alphaEligible || !props.enabled || activeTab !== "context") return;
    const request = ++collectionRequests.current.proposals;
    void fetchAgentNetworkContextProposals().then((response) => {
      if (request === collectionRequests.current.proposals) setProposals(response.items);
    }).catch(() => setMessage("Guard could not read quarantined context."));
  }, [activeTab, props.alphaEligible, props.enabled]);
  reactExports.useEffect(() => {
    if (!props.alphaEligible || !props.enabled || activeTab !== "agents") return;
    const request = ++collectionRequests.current.agents;
    void fetchAgentNetworkAgents().then((response) => {
      if (request === collectionRequests.current.agents) setAgents(response.items);
    }).catch(() => setMessage("Guard could not read the live agent roster."));
  }, [activeTab, props.alphaEligible, props.enabled]);
  reactExports.useEffect(() => {
    if (!props.alphaEligible || !props.enabled || activeTab !== "audit") return;
    const request = ++collectionRequests.current.audit;
    void fetchAgentNetworkAudit().then((response) => {
      if (request === collectionRequests.current.audit) setAudit(response.items);
    }).catch(() => setMessage("Guard could not read local Network audit."));
  }, [activeTab, props.alphaEligible, props.enabled]);
  reactExports.useEffect(() => {
    if (!props.alphaEligible || !props.enabled) return;
    const request = ++collectionRequests.current.recovery;
    void fetchAgentNetworkRecovery().then((value) => {
      if (request === collectionRequests.current.recovery) setRecovery(value);
    }).catch(() => setMessage("Guard could not read Network recovery state."));
  }, [props.alphaEligible, props.enabled]);
  reactExports.useEffect(() => {
    if (!props.alphaEligible || !props.enabled || activeTab !== "work") return;
    const request = ++collectionRequests.current.work;
    void fetchAgentNetworkWork().then((response) => {
      if (request === collectionRequests.current.work) setWorkItems(response.items);
    }).catch(() => setMessage("Guard could not read delegated work."));
  }, [activeTab, props.alphaEligible, props.enabled]);
  if (!props.alphaEligible || !props.enabled) return /* @__PURE__ */ jsxRuntimeExports.jsx(EmptyState, { title: props.alphaEligible ? "Enable Agent Networks in Settings" : "Networks are unavailable in this build", body: props.alphaEligible ? "Open Settings → Experimental features to opt in. Guard keeps the feature idle until you enable it." : "Networks are available only in an eligible Guard alpha release. Stable builds cannot discover or enable this feature.", tone: "teach", action: props.alphaEligible ? /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { onClick: () => props.onNavigate("/settings?section=experimental"), children: "Open Experimental features" }) : void 0 });
  const tabs = [
    ["activity", "Activity"],
    ["agents", "Agents"],
    ["context", "Context"],
    ["work", "Work"],
    ["policies", "Policies"],
    ["audit", "Audit"]
  ];
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-8 pb-12", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(WorkspacePageHeader, { eyebrow: "Alpha feature", title: route === "/networks/new" ? "Create a Network" : route === "/networks/join" ? "Join a Network" : routeNetworkId ? "Network workspace" : "Networks", description: route === "/networks/join" ? "Verify the invite and every member fingerprint before encrypted collaboration starts." : routeNetworkId ? `Network ${routeNetworkId} · local keys only` : "A local trust boundary for encrypted agent collaboration.", actions: /* @__PURE__ */ jsxRuntimeExports.jsxs(Badge, { tone: "warning", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniBeaker, { "aria-hidden": "true" }),
      "Alpha"
    ] }) }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("section", { className: "rounded-2xl bg-gradient-to-br from-brand-dark via-[#4b4f88] to-brand-blue p-6 text-white shadow-sm sm:p-8", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center gap-4", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniLockClosed, { className: "h-8 w-8", "aria-hidden": "true" }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(Badge, { tone: "info", children: "Endpoint encrypted" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "mt-3 text-2xl font-semibold", children: "Build a trusted space for agents." }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 max-w-2xl text-sm leading-6 text-white/75", children: "Guard holds the keys and approvals locally. The broker routes encrypted envelopes and reports delivery metadata without reading conversations." })
      ] })
    ] }) }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "grid gap-6 lg:grid-cols-3", children: [[HiMiniShieldCheck, "Secure Guard", "Create or unlock the device identity that protects local Network keys."], [HiMiniLockClosed, "Pair an agent", "Register a runtime and verify its fingerprint before it joins."], [HiMiniBeaker, "Create or join", "Review membership policy and send a verified encrypted ping."]].map(([Icon, title, body]) => /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "rounded-2xl border border-brand-dark/10 bg-white p-6", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(Icon, { className: "h-7 w-7 text-brand-blue", "aria-hidden": "true" }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: "Network step" }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "mt-2 text-xl font-semibold text-brand-dark", children: title }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 text-sm leading-6 text-slate-500", children: body })
    ] }, title)) }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("nav", { className: "flex gap-2 overflow-x-auto border-b border-slate-200", "aria-label": "Network sections", children: tabs.map(([value, label]) => /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", onClick: () => setActiveTab(value), className: `min-h-11 whitespace-nowrap border-b-2 px-3 text-sm font-medium ${activeTab === value ? "border-brand-blue text-brand-blue" : "border-transparent text-slate-500"}`, "aria-current": activeTab === value ? "page" : void 0, children: label }, value)) }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "rounded-2xl border border-brand-dark/10 bg-white p-6", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: tabs.find(([value]) => value === activeTab)?.[1] ?? "Activity" }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "mt-2 text-xl font-semibold text-brand-dark", children: activeTab === "activity" ? "Encrypted activity, at a glance" : activeTab === "agents" ? "Members and trust" : activeTab === "context" ? "Quarantined context proposals" : activeTab === "work" ? "Bounded delegation" : activeTab === "policies" ? "Admission policy" : "Local audit" }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 max-w-2xl text-sm leading-6 text-slate-500", children: activeTab === "activity" ? "Accepted, delivered, decrypted, displayed, and acknowledged remain separate states." : activeTab === "agents" ? "Verify fingerprints and capabilities before an agent can share context." : activeTab === "context" ? "Remote CIGAR packages stay unverified until you admit them locally." : activeTab === "work" ? "Every Plan or Run has a capability pack, budget, deadline, pause, and stop control." : activeTab === "policies" ? "Choose who may join, what may be shared, and which actions require approval." : "Receipts contain decisions and digests without conversation content." }),
      activeTab === "context" ? /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "mt-5 space-y-3", children: proposals.length === 0 ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm text-slate-500", children: "No context packages are waiting for local review." }) : proposals.map((proposal) => /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "rounded-xl border border-slate-200 p-4", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-medium text-brand-dark", children: proposal.package.package_id }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1 text-xs text-slate-500", children: [
            proposal.package.disclosure_class,
            " · revision ",
            proposal.package.revision,
            " · source ",
            proposal.package.source_digest.slice(0, 12),
            "…"
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(Badge, { tone: proposal.state === "quarantined" ? "warning" : proposal.state === "admitted" ? "success" : "info", children: proposal.state })
        ] }),
        proposal.state === "quarantined" ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex gap-2", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { onClick: () => void updateAgentNetworkContextProposal(proposal.package.package_id, "admit").then(() => setProposals((items) => items.map((item) => item.package.package_id === proposal.package.package_id ? { ...item, state: "admitted" } : item))), children: "Admit" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: () => void updateAgentNetworkContextProposal(proposal.package.package_id, "reject").then(() => setProposals((items) => items.map((item) => item.package.package_id === proposal.package.package_id ? { ...item, state: "rejected" } : item))), children: "Reject" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: () => void updateAgentNetworkContextProposal(proposal.package.package_id, "report").then(() => setProposals((items) => items.map((item) => item.package.package_id === proposal.package.package_id ? { ...item, state: "reported" } : item))), children: "Report" })
        ] }) : null
      ] }) }, proposal.package.package_id)) }) : activeTab === "work" ? /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "mt-5 space-y-3", children: workItems.length === 0 ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm text-slate-500", children: "No delegated work has been requested." }) : workItems.map((work) => /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "rounded-xl border border-slate-200 p-4", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-medium text-brand-dark", children: work.work_id }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1 text-xs text-slate-500", children: [
            work.mode,
            " · budget ",
            work.budget_units,
            " · deadline ",
            work.deadline_at
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(Badge, { tone: work.state === "completed" ? "success" : work.state === "awaiting_approval" ? "warning" : "info", children: work.state })
        ] }),
        work.state === "awaiting_approval" ? /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: () => void updateAgentNetworkWork(work.work_id, "cancel").then(() => setWorkItems((items) => items.map((item) => item.work_id === work.work_id ? { ...item, state: "canceled" } : item))), children: "Cancel" }) : null
      ] }) }, work.work_id)) }) : null
    ] }),
    activeTab === "agents" ? /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "rounded-2xl border border-brand-dark/10 bg-white p-6", "aria-live": "polite", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-xl border border-dashed border-slate-300 p-4", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center justify-between gap-3", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-medium text-brand-dark", children: "Register a local agent" }),
            /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-xs text-slate-500", children: "Only public identity metadata enters this local roster. Private keys stay with the agent." })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: () => setRegistering((value) => !value), children: registering ? "Close" : "Register" })
        ] }),
        registering ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-4 grid gap-3 sm:grid-cols-2", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("input", { "aria-label": "Agent id", placeholder: "Agent id", value: agentForm.agent_id, onChange: (event) => setAgentForm((form) => ({ ...form, agent_id: event.target.value })), className: "rounded-lg border px-3 py-2 text-sm" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("input", { "aria-label": "Display name", placeholder: "Display name", value: agentForm.display_name, onChange: (event) => setAgentForm((form) => ({ ...form, display_name: event.target.value })), className: "rounded-lg border px-3 py-2 text-sm" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("input", { "aria-label": "Provider", placeholder: "Provider", value: agentForm.provider, onChange: (event) => setAgentForm((form) => ({ ...form, provider: event.target.value })), className: "rounded-lg border px-3 py-2 text-sm" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("input", { "aria-label": "Fingerprint sha256", placeholder: "Fingerprint SHA-256", value: agentForm.fingerprint_sha256, onChange: (event) => setAgentForm((form) => ({ ...form, fingerprint_sha256: event.target.value })), className: "rounded-lg border px-3 py-2 text-sm" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("input", { "aria-label": "Capability digest", placeholder: "Capability digest", value: agentForm.capability_digest, onChange: (event) => setAgentForm((form) => ({ ...form, capability_digest: event.target.value })), className: "rounded-lg border px-3 py-2 text-sm" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("input", { "aria-label": "Public key", placeholder: "Public key, base64url", value: agentForm.public_key, onChange: (event) => setAgentForm((form) => ({ ...form, public_key: event.target.value })), className: "rounded-lg border px-3 py-2 text-sm" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "sm:col-span-2 flex justify-end", children: /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: !routeNetworkId || Object.values(agentForm).some((value) => !value.trim()), onClick: () => void registerAgentNetworkAgent({ ...agentForm, network_id: routeNetworkId ?? "" }).then(() => {
            setRegistering(false);
            setMessage("Agent registered. Compare the full fingerprint before verifying it.");
            return fetchAgentNetworkAgents();
          }).then((response) => setAgents(response.items)).catch(() => setMessage("Guard rejected the agent registration. Check every digest and public key.")), children: "Register securely" }) })
        ] }) : null
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "mt-4 space-y-3", children: agents.length === 0 ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm text-slate-500", children: "No runtimes are registered for this Network." }) : agents.map((agent) => /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "rounded-xl border border-slate-200 p-4", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-medium text-brand-dark", children: agent.display_name }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1 text-xs text-slate-500", children: [
            agent.provider,
            " · fingerprint ",
            agent.fingerprint_prefix,
            "… · ",
            agent.capability_state,
            " capability"
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(Badge, { tone: agent.state === "paired" ? "success" : agent.state === "revoked" ? "info" : "warning", children: agent.state })
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex gap-2", children: [
          agent.state === "pending_pairing" ? /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "text-xs text-slate-500", children: "Compare the full fingerprint locally before approval." }) : null,
          agent.state === "paused" ? /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "text-xs text-slate-500", children: "Resume requires full fingerprint confirmation." }) : agent.state !== "revoked" ? /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: () => void updateAgentNetworkAgent(agent.agent_id, "pause").then(() => setAgents((items) => items.map((item) => item.agent_id === agent.agent_id ? { ...item, state: "paused" } : item))), children: "Pause" }) : null,
          agent.state !== "revoked" ? /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: () => void updateAgentNetworkAgent(agent.agent_id, "revoke").then(() => setAgents((items) => items.map((item) => item.agent_id === agent.agent_id ? { ...item, state: "revoked" } : item))), children: "Revoke" }) : null
        ] })
      ] }) }, agent.agent_id)) })
    ] }) : null,
    activeTab === "audit" ? /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "rounded-2xl border border-brand-dark/10 bg-white p-6", "aria-live": "polite", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "space-y-3", children: audit.length === 0 ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm text-slate-500", children: "No local Network audit events yet." }) : audit.map((event) => /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-xl border border-slate-200 p-4", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "font-medium text-brand-dark", children: [
          event.action,
          " · ",
          event.outcome
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1 text-xs text-slate-500", children: [
          "Target digest ",
          event.target_digest.slice(0, 12),
          "… · ",
          event.at
        ] })
      ] }, event.event_id)) }),
      recovery?.required ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-5 rounded-xl border border-amber-200 bg-amber-50 p-4", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-medium text-amber-900", children: "Local Network recovery is required." }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-sm text-amber-800", children: "Verify the encrypted state before resuming member activity." }),
        /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: () => void acknowledgeAgentNetworkRecovery().then(setRecovery), children: "Acknowledge recovery" })
      ] }) : null
    ] }) : null,
    /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "rounded-2xl border border-dashed border-brand-dark/20 bg-surface-1 p-6 sm:p-8", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col gap-5 sm:flex-row sm:items-center sm:justify-between", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: route === "/networks/join" ? "Join flow" : routeNetworkId ? "Network workspace" : "First Network" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "mt-2 text-xl font-semibold text-brand-dark", children: route === "/networks/join" ? "Paste a signed invite to begin." : routeNetworkId ? "The encrypted workspace is ready." : "Your encrypted workspace starts here." }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-2 text-sm text-slate-500", children: [
            status?.networks ?? 0,
            " local Networks · ",
            status?.broker ?? "ciphertext-only",
            " broker view · ",
            status?.secure_storage ?? "encrypted local state"
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1 text-xs text-slate-500", children: [
            status?.work ?? 0,
            " work items · ",
            status?.hook_effects ?? 0,
            " hook receipts",
            status?.device_key_id ? ` · identity ${status.device_key_id.slice(0, 16)}…` : ""
          ] })
        ] }),
        route !== "/networks/join" ? /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { onClick: () => setOpen(true), children: "Create a Network" }) : /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: () => props.onNavigate("/networks"), children: "Back to Networks" })
      ] }),
      route === "/networks/join" ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-5 rounded-xl border bg-white p-5", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("label", { className: "block text-sm font-medium text-brand-dark", htmlFor: "network-invite", children: "Signed invite JSON" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("textarea", { id: "network-invite", value: invite, onChange: (event) => {
          const value = event.target.value;
          setInvite(value);
          try {
            setParsedInvite(JSON.parse(value));
            setFingerprintConfirmed(false);
          } catch {
            setParsedInvite(null);
            setFingerprintConfirmed(false);
          }
        }, placeholder: "Paste the one-time invite from the Network owner", className: "mt-2 min-h-28 w-full rounded-lg border px-3 py-2" }),
        parsedInvite ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-4 rounded-xl border border-amber-200 bg-amber-50 p-4", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm font-medium text-amber-950", children: "Verify the owner fingerprint out of band" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 break-all font-mono text-xs text-amber-900", children: parsedInvite.owner_fingerprint_sha256 }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "mt-3 flex items-start gap-2 text-sm text-amber-900", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("input", { type: "checkbox", checked: fingerprintConfirmed, onChange: (event) => setFingerprintConfirmed(event.target.checked), className: "mt-0.5" }),
            "I compared this full fingerprint with the Network owner."
          ] })
        ] }) : null,
        /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "mt-4 flex justify-end", children: /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: !parsedInvite || !fingerprintConfirmed, onClick: () => {
          if (!parsedInvite) return;
          void joinAgentNetwork(parsedInvite, parsedInvite.owner_fingerprint_sha256).then(() => {
            setMessage("Network joined. Verify every member fingerprint before sharing context.");
            props.onNavigate(`/networks/${encodeURIComponent(parsedInvite.network_id)}`);
          }).catch(() => setMessage("Guard rejected the invite. Check its expiry, signature, and owner fingerprint."));
        }, children: "Join securely" }) }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-3 text-xs text-slate-500", children: "Guard validates the alpha capability, invite signature, expiry, owner fingerprint confirmation, and MLS Welcome locally before any context is admitted." })
      ] }) : null,
      createdNetwork ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-5 flex flex-col gap-5 rounded-xl border bg-white p-5 sm:flex-row sm:items-center", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "rounded-xl bg-white p-3 shadow-sm", children: /* @__PURE__ */ jsxRuntimeExports.jsx(QRCode, { value: createdNetwork.join_uri, size: 144, "aria-label": "Scan this QR code to open the secure Network join flow" }) }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: "Share a secure join handoff" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 text-sm text-slate-500", children: "The QR code opens the local Desktop join flow. It contains no token, key, Network content, or member identity." }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-3 break-all font-mono text-xs text-brand-dark", children: [
            "Owner fingerprint ",
            createdNetwork.invite.owner_fingerprint_sha256
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", className: "mt-3 text-sm font-medium text-brand-blue underline", onClick: () => void navigator.clipboard?.writeText(createdNetwork.invite.owner_fingerprint_sha256), children: "Copy owner fingerprint" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", className: "mt-3 block text-sm font-medium text-brand-blue underline", onClick: () => void navigator.clipboard?.writeText(JSON.stringify(createdNetwork.invite)), children: "Copy signed invite" })
        ] })
      ] }) : null,
      open ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-5 rounded-xl border bg-white p-5", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("label", { className: "block text-sm font-medium text-brand-dark", htmlFor: "network-name", children: "Network name" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("input", { id: "network-name", value: name, maxLength: 120, onChange: (event) => setName(event.target.value), className: "mt-2 w-full rounded-lg border px-3 py-2", autoFocus: true }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-4 flex justify-end gap-3", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: () => setOpen(false), children: "Cancel" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: !name.trim(), onClick: () => void createAgentNetwork(name.trim()).then((created) => {
            setOpen(false);
            setCreatedNetwork(created);
            setMessage("Network created. Verify every member fingerprint before sharing context.");
            props.onNavigate(`/networks/${encodeURIComponent(created.network_id)}`);
          }).catch(() => setMessage("Guard could not create the Network.")), children: "Create securely" })
        ] })
      ] }) : null,
      message ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-4 text-sm text-emerald-700", role: "status", children: message }) : null
    ] })
  ] });
}
export {
  NetworkWorkspace
};
