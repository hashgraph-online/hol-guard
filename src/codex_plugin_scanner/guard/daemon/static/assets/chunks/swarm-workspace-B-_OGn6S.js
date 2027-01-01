const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/chunks/agent-map-CaOuBgWg.js","assets/guard-dashboard.js","assets/index.css","assets/chunks/swarm-Ca_1fpkG.js","assets/chunks/swarm-handoff-BIqKreGh.js","assets/swarm.css","assets/chunks/work-DPWaZlHI.js","assets/chunks/composer-BSaCe-6i.js","assets/chunks/api-Aiod28Nk.js","assets/chunks/inspector-PS7MjRC3.js"])))=>i.map(i=>d[i]);
import { r as reactExports, f as fetchContextAssistance, l as listContextWorkspaces, u as useGuardAwayNoticeShown, j as jsxRuntimeExports, H as HiMiniPlus, a as HiMiniSquares2X2, b as HiMiniFolder, c as HiMiniMagnifyingGlass, d as HiMiniListBullet, e as HiMiniArrowPath, g as loadWorkspaceModule, h as browserSessionStorage, _ as __vitePreload } from "../guard-dashboard.js";
import { w as withAcceptedAgents, p as projectsFor, f as filterAgents, i as isLive, U as UNKNOWN_PROJECT } from "./swarm-Ca_1fpkG.js";
import { r as readSwarm, e as enrollmentRef } from "./api-Aiod28Nk.js";
import "./swarm-handoff-BIqKreGh.js";
function useSwarm() {
  const [snapshot, setSnapshot] = reactExports.useState(null);
  const [loading, setLoading] = reactExports.useState(true);
  const [error, setError] = reactExports.useState(null);
  const [refresh, setRefresh] = reactExports.useState(0);
  const [context, setContext] = reactExports.useState({ enabled: null, scopes: null });
  const generation = reactExports.useRef(0);
  const refreshNow = reactExports.useCallback(() => setRefresh((n) => n + 1), []);
  const accepted = reactExports.useRef({ epoch: "", agents: /* @__PURE__ */ new Map() });
  const acceptAgent = reactExports.useCallback((agent) => setSnapshot((old) => {
    if (!old) return old;
    if (accepted.current.epoch !== old.epoch) accepted.current = { epoch: old.epoch, agents: /* @__PURE__ */ new Map() };
    accepted.current.agents.set(agent.id, agent);
    return { ...old, agents: [...old.agents.filter((a) => a.id !== agent.id), agent] };
  }), []);
  reactExports.useEffect(() => {
    const current = ++generation.current;
    const abort = new AbortController();
    let timer;
    let inFlight = false;
    async function poll() {
      if (abort.signal.aborted || inFlight) return;
      if (document.hidden) {
        timer = setTimeout(poll, 3e3);
        return;
      }
      inFlight = true;
      try {
        const next = await readSwarm(abort.signal);
        if (generation.current === current && !abort.signal.aborted) {
          setSnapshot((old) => {
            if (old && old.epoch === next.epoch && old.observed_at_ms > next.observed_at_ms) return old;
            if (accepted.current.epoch !== next.epoch) accepted.current = { epoch: next.epoch, agents: /* @__PURE__ */ new Map() };
            return withAcceptedAgents(next, accepted.current.agents);
          });
          setError(null);
        }
      } catch (e) {
        if (!abort.signal.aborted && generation.current === current) setError(e instanceof Error ? e.message : "Swarm is unavailable.");
      } finally {
        inFlight = false;
        if (!abort.signal.aborted) {
          setLoading(false);
          timer = setTimeout(poll, 3e3);
        }
      }
    }
    function visible() {
      if (!document.hidden) {
        clearTimeout(timer);
        void poll();
      }
    }
    void poll();
    document.addEventListener("visibilitychange", visible);
    return () => {
      abort.abort();
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", visible);
    };
  }, [refresh]);
  reactExports.useEffect(() => {
    const abort = new AbortController();
    let timer;
    async function poll() {
      if (abort.signal.aborted) return;
      try {
        if (!document.hidden) {
          const status = await fetchContextAssistance(abort.signal);
          const scopes = status.effective_enabled ? await listContextWorkspaces(abort.signal) : [];
          if (!abort.signal.aborted) setContext({ enabled: status.effective_enabled, scopes });
        }
      } catch {
        if (!abort.signal.aborted) setContext({ enabled: null, scopes: null });
      } finally {
        if (!abort.signal.aborted) timer = setTimeout(poll, 15e3);
      }
    }
    void poll();
    return () => {
      abort.abort();
      clearTimeout(timer);
    };
  }, [refresh]);
  return { snapshot, loading, error, stale: error !== null, context, refresh: refreshNow, acceptAgent };
}
const load = (id, loader) => loadWorkspaceModule(loader, { moduleId: id, storage: browserSessionStorage() });
const AgentMap = reactExports.lazy(() => load("swarm-agent-map", () => __vitePreload(() => import("./agent-map-CaOuBgWg.js"), true ? __vite__mapDeps([0,1,2,3,4,5,6]) : void 0)).then((module) => ({ default: module.AgentMap })));
const AgentComposer = reactExports.lazy(() => load("swarm-composer", () => __vitePreload(() => import("./composer-BSaCe-6i.js"), true ? __vite__mapDeps([7,1,2,8,3,4,5,6]) : void 0)).then((module) => ({ default: module.AgentComposer })));
const AgentInspector = reactExports.lazy(() => load("swarm-inspector", () => __vitePreload(() => import("./inspector-PS7MjRC3.js"), true ? __vite__mapDeps([9,1,2,4,8,3,5]) : void 0)).then((module) => ({ default: module.AgentInspector })));
function LocalTask({ onNavigate, close, started }) {
  const { snapshot, stale, error, refresh } = useSwarm();
  const awayNoticeShown = useGuardAwayNoticeShown();
  const [pending, setPending] = reactExports.useState();
  const complete = reactExports.useRef(started);
  reactExports.useEffect(() => {
    complete.current = started;
  }, [started]);
  reactExports.useEffect(() => {
    if (!pending) return;
    const timeout = setTimeout(() => complete.current(), 5e3);
    return () => clearTimeout(timeout);
  }, [pending]);
  reactExports.useEffect(() => {
    if (!pending || !snapshot || stale) return;
    if (pending.epoch !== snapshot.epoch) return started();
    const match = snapshot.agents.find((a) => a.id === pending.id && a.harness === pending.harness && a.started_at_ms === pending.start);
    const ref = match && enrollmentRef(match);
    if (ref) started(ref);
  }, [pending, snapshot, stale, started]);
  if (pending) return /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Task started. Waiting for the app to connect…" });
  if (!snapshot) return /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "status", children: [
    (awayNoticeShown ? null : error) ?? "Checking local apps…",
    " ",
    /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", onClick: close, children: "Cancel" })
  ] });
  return /* @__PURE__ */ jsxRuntimeExports.jsx(
    AgentComposer,
    {
      snapshot,
      stale,
      initialProject: "",
      onNavigate,
      onClose: close,
      onLaunched: (agent) => {
        if (agent.state !== "starting" || agent.origin !== "managed") return started(enrollmentRef(agent));
        setPending({ epoch: snapshot.epoch, id: agent.id, harness: agent.harness, start: agent.started_at_ms });
        refresh();
      }
    }
  );
}
function reviewsLabel(reviews) {
  if (reviews === null) return "Open Guard reviews";
  return reviews.length === 1 ? "1 Guard review" : `${reviews.length} Guard reviews`;
}
function SwarmWorkspace({ onEnroll, onNavigate, reviews = null, onOpenRequest }) {
  const { snapshot, loading, error, stale, context, refresh, acceptAgent } = useSwarm();
  const awayNoticeShown = useGuardAwayNoticeShown();
  const [selected, setSelected] = reactExports.useState(() => new URLSearchParams(window.location.search).get("agent"));
  const [project, setProject] = reactExports.useState(null);
  const [search, setSearch] = reactExports.useState("");
  const [attention, setAttention] = reactExports.useState(false);
  const [mode, setMode] = reactExports.useState("list");
  const [composing, setComposing] = reactExports.useState(false);
  const stageRef = reactExports.useRef(null);
  const previousEpoch = reactExports.useRef(null);
  const [restarted, setRestarted] = reactExports.useState(false);
  const agents = snapshot?.agents ?? [];
  const projects = reactExports.useMemo(() => projectsFor(agents), [agents]);
  const visible = reactExports.useMemo(() => filterAgents(agents, project, search, attention), [agents, project, search, attention]);
  const active = agents.filter(isLive).length;
  const needsAttention = agents.filter((a) => ["needs_attention", "failed", "interrupted"].includes(a.state)).length;
  const activeProjects = projects.filter((p) => p.path && p.agents.some(isLive)).length;
  const chosen = visible.find((a) => a.id === selected);
  const chosenReviews = chosen?.workspace ? (reviews ?? []).filter((r) => r.workspace === chosen.workspace && r.harness === chosen.harness && r.status === "pending") : [];
  let connection = "Live on this computer";
  if (loading) connection = "Connecting";
  if (stale) connection = "Reconnecting";
  let contextStatus = "off";
  if (context.enabled === null) contextStatus = "checking…";
  else if (context.enabled) contextStatus = "on, by project";
  let emptyHeading = "No agents running yet";
  let emptyCopy = "Start a task here to follow and direct it. Coding agents you open in a terminal appear on their own.";
  if (!snapshot) {
    emptyHeading = "Guard can’t show your agents right now";
    emptyCopy = (awayNoticeShown ? null : error) ?? "Your agents may still be working. This list fills in once Guard answers.";
  } else if (agents.length) {
    emptyHeading = "No agents in this view";
    emptyCopy = "Try another project or clear your search and attention filter.";
  }
  reactExports.useEffect(() => {
    if (snapshot && previousEpoch.current && previousEpoch.current !== snapshot.epoch) {
      setRestarted(true);
      setSelected(null);
    }
    if (snapshot) previousEpoch.current = snapshot.epoch;
  }, [snapshot?.epoch]);
  function closeDetails() {
    const button = stageRef.current?.querySelector("button[aria-pressed=true]");
    setSelected(null);
    (button ?? stageRef.current?.querySelector('input[aria-label="Search agents and projects"]'))?.focus();
  }
  let emptyAction = awayNoticeShown ? null : /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", className: "swarm-button", onClick: refresh, children: "Reconnect" });
  if (snapshot && agents.length) emptyAction = /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", className: "swarm-button", onClick: () => {
    setSearch("");
    setProject(null);
    setAttention(false);
  }, children: "Clear filters" });
  else if (snapshot) emptyAction = /* @__PURE__ */ jsxRuntimeExports.jsxs("button", { type: "button", className: "swarm-button swarm-button--primary", disabled: stale, onClick: () => setComposing(true), children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniPlus, {}),
    onEnroll ? "Start your first local task" : "Start your first agent"
  ] });
  let stage = /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "swarm-empty", role: snapshot ? void 0 : "status", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { children: emptyHeading }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: emptyCopy }),
    emptyAction
  ] });
  if (loading && !snapshot) stage = /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "swarm-empty", role: "status", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { children: "Finding your agents" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "Checking this computer for coding agents…" })
  ] });
  else if (visible.length) stage = /* @__PURE__ */ jsxRuntimeExports.jsx(AgentMap, { agents: visible, selected, onSelect: setSelected, context, mode });
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "swarm-workspace", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("header", { className: "swarm-header", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("h1", { children: "Swarm" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "The coding agents running on this computer, grouped by project." })
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "swarm-header-actions", children: [
        onEnroll && /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", className: "swarm-button", disabled: !snapshot || stale, onClick: () => setComposing(true), children: "Start a local task" }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "button",
          {
            type: "button",
            className: "swarm-button swarm-button--primary",
            disabled: !onEnroll && (!snapshot || stale),
            onClick: () => onEnroll ? onEnroll("") : setComposing(true),
            children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniPlus, { "aria-hidden": "true" }),
              onEnroll ? "Add an agent" : "New agent"
            ]
          }
        )
      ] })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "swarm-overview", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "swarm-stat", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { children: snapshot ? active : "—" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: "active" })
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("button", { type: "button", className: `swarm-stat ${attention ? "is-selected" : ""}`, "aria-pressed": attention, onClick: () => setAttention(!attention), children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { children: snapshot ? needsAttention : "—" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: needsAttention === 1 ? "needs attention" : "need attention" })
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "swarm-stat", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { children: snapshot ? activeProjects : "—" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: activeProjects === 1 ? "project in use" : "projects in use" })
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("button", { type: "button", className: "swarm-stat", onClick: () => onNavigate("/cigar"), children: [
        "CIGAR context: ",
        contextStatus
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: `swarm-connection ${stale ? "is-stale" : ""}`, children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("i", { "aria-hidden": "true" }),
        connection
      ] })
    ] }),
    error && snapshot && !awayNoticeShown ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "swarm-banner swarm-banner--error", role: "status", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { children: [
        error,
        " Showing the last confirmed agents."
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", onClick: refresh, children: "Reconnect" })
    ] }) : null,
    restarted ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "swarm-banner", role: "status", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: "Guard restarted. Previous tasks have not been relaunched. Check each agent before sending new work." }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", onClick: () => setRestarted(false), children: "Dismiss" })
    ] }) : null,
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: `swarm-body ${chosen ? "has-inspector" : ""}`, children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("nav", { className: "swarm-project-rail", "aria-label": "Swarm projects", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { children: "Projects" }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("button", { type: "button", className: !project ? "is-selected" : "", "aria-pressed": !project, onClick: () => setProject(null), children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniSquares2X2, { "aria-hidden": "true" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: "All projects" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("b", { children: agents.length })
        ] }),
        projects.map((p) => /* @__PURE__ */ jsxRuntimeExports.jsxs("button", { type: "button", className: project === p.id ? "is-selected" : "", "aria-pressed": project === p.id, onClick: () => setProject(p.id), title: p.path ?? "Project not reported", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniFolder, { "aria-hidden": "true" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: p.name }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("b", { children: p.agents.length })
        ] }, p.id))
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "swarm-canvas", "aria-label": "Swarm agents", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "swarm-toolbar", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "swarm-search", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniMagnifyingGlass, { "aria-hidden": "true" }),
            /* @__PURE__ */ jsxRuntimeExports.jsx("input", { "aria-label": "Search agents and projects", placeholder: "Search agents and projects", value: search, onChange: (e) => setSearch(e.target.value) })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "swarm-view-toggle", role: "group", "aria-label": "Agent view", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("button", { type: "button", "aria-pressed": mode === "map", onClick: () => setMode("map"), "aria-label": "Grid view", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniSquares2X2, { "aria-hidden": "true" }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: "Grid" })
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("button", { type: "button", "aria-pressed": mode === "list", onClick: () => setMode("list"), "aria-label": "List view", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniListBullet, { "aria-hidden": "true" }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: "List" })
            ] })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", className: "swarm-icon-button", onClick: refresh, "aria-label": "Refresh agents", children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniArrowPath, {}) })
        ] }),
        attention ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "swarm-filter-note", children: [
          "Showing agents that need attention",
          /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", onClick: () => setAttention(false), children: "Show all" })
        ] }) : null,
        /* @__PURE__ */ jsxRuntimeExports.jsx("div", { ref: stageRef, children: /* @__PURE__ */ jsxRuntimeExports.jsx(reactExports.Suspense, { fallback: /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "swarm-empty", role: "status", children: /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "Loading agents…" }) }), children: stage }) }),
        snapshot ? /* @__PURE__ */ jsxRuntimeExports.jsxs("footer", { className: "swarm-coverage", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { children: [
            snapshot.discovery.detail,
            snapshot.discovery.limited ? " Discovery is limited to the first 256 processes." : ""
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { children: [
            visible.length,
            " shown"
          ] })
        ] }) : null
      ] }),
      chosen && snapshot ? /* @__PURE__ */ jsxRuntimeExports.jsx(reactExports.Suspense, { fallback: /* @__PURE__ */ jsxRuntimeExports.jsx("aside", { className: "swarm-inspector", "aria-label": "Agent details", children: /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "Loading agent details…" }) }), children: /* @__PURE__ */ jsxRuntimeExports.jsx(AgentInspector, { onEnroll, agent: chosen, epoch: snapshot.epoch, stale, onClose: closeDetails, onRefresh: refresh, onAccepted: acceptAgent, onNavigate, context, reviews: chosenReviews, onOpenRequest }, `${snapshot.epoch}:${chosen.id}`) }) : null
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "swarm-bottom-note", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: "You can direct agents you start here. Agents started elsewhere stay in their own apps." }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("button", { className: "swarm-text-button", type: "button", onClick: () => onNavigate("/protect"), children: "Manage apps" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("button", { className: "swarm-text-button", type: "button", onClick: () => onNavigate("/inbox"), children: reviewsLabel(reviews) })
      ] })
    ] }),
    composing && snapshot ? /* @__PURE__ */ jsxRuntimeExports.jsx(reactExports.Suspense, { fallback: null, children: /* @__PURE__ */ jsxRuntimeExports.jsx(AgentComposer, { snapshot, stale, initialProject: project && project !== UNKNOWN_PROJECT ? project : "", onClose: () => setComposing(false), onNavigate, onLaunched: (agent) => {
      acceptAgent(agent);
      setSelected(agent.id);
      setComposing(false);
      setProject(null);
      setSearch("");
      setAttention(false);
      refresh();
    } }) }) : null
  ] });
}
export {
  LocalTask,
  SwarmWorkspace
};
