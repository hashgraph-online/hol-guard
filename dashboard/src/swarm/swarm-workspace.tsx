import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react";
import { HiMiniArrowPath, HiMiniCircleStack, HiMiniFolder, HiMiniListBullet, HiMiniMagnifyingGlass, HiMiniPlus, HiMiniSquares2X2, HiMiniComputerDesktop, HiMiniCommandLine } from "react-icons/hi2";
import type { GuardApprovalRequest } from "../guard-types";
import { browserSessionStorage, loadWorkspaceModule } from "../lazy-workspace";
import { filterAgents, isLive, projectsFor, UNKNOWN_PROJECT } from "./model";
import { useGuardAwayNoticeShown } from "../guard-away-context";
import { useSwarm } from "./use-swarm";
import { enrollmentRef } from "./api";
import "./swarm.css";

const load = <T,>(id: string, loader: () => Promise<T>) => loadWorkspaceModule(loader, { moduleId: id, storage: browserSessionStorage() });
const AgentMap = lazy(() => load("swarm-agent-map", () => import("./agent-map")).then((module) => ({ default: module.AgentMap })));
const AgentComposer = lazy(() => load("swarm-composer", () => import("./composer")).then((module) => ({ default: module.AgentComposer })));
const AgentInspector = lazy(() => load("swarm-inspector", () => import("./inspector")).then((module) => ({ default: module.AgentInspector })));

type Props = { onEnroll?: (ref: string) => void; onNavigate: (path: string) => void; reviews?: GuardApprovalRequest[] | null; onOpenRequest: (id: string) => void };

export function LocalTask({ onNavigate, close, started }: {
  onNavigate: (path: string) => void; close: () => void; started: (ref?: string) => void;
}) {
  const { snapshot, stale, error, refresh } = useSwarm();
  const awayNoticeShown = useGuardAwayNoticeShown();
  const [pending, setPending] = useState<{ epoch: string; id: string; harness: string; start: number }>();
  const complete = useRef(started);
  useEffect(() => { complete.current = started; }, [started]);
  useEffect(() => {
    if (!pending) return;
    const timeout = setTimeout(() => complete.current(), 5000);
    return () => clearTimeout(timeout);
  }, [pending]);
  useEffect(() => {
    if (!pending || !snapshot || stale) return;
    if (pending.epoch !== snapshot.epoch) return started();
    const match = snapshot.agents.find(a => a.id === pending.id && a.harness === pending.harness && a.started_at_ms === pending.start);
    const ref = match && enrollmentRef(match);
    if (ref) started(ref);
  }, [pending, snapshot, stale, started]);
  if (pending) return <p role="status">Task started. Waiting for the app to connect…</p>;
  if (!snapshot) return <p role="status">{(awayNoticeShown ? null : error) ?? "Checking local apps…"} <button type="button" onClick={close}>Cancel</button></p>;
  return <AgentComposer snapshot={snapshot} stale={stale} initialProject="" onNavigate={onNavigate}
    onClose={close} onLaunched={agent => {
      if (agent.state !== "starting" || agent.origin !== "managed") return started(enrollmentRef(agent));
      setPending({ epoch: snapshot.epoch, id: agent.id, harness: agent.harness, start: agent.started_at_ms });
      refresh();
    }} />;
}

export function SwarmWorkspace({ onEnroll, onNavigate, reviews = null, onOpenRequest }: Props) {
  const { snapshot, loading, error, stale, context, refresh, acceptAgent } = useSwarm();
  // The notice above already says it, and Swarm reads again every few seconds.
  const awayNoticeShown = useGuardAwayNoticeShown();
  const [selected, setSelected] = useState<string | null>(() => new URLSearchParams(window.location.search).get("agent"));
  const [project, setProject] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [attention, setAttention] = useState(false);
  const [mode, setMode] = useState<"map" | "list">("map");
  const [composing, setComposing] = useState(false);
  const stageRef = useRef<HTMLDivElement>(null);
  const previousEpoch = useRef<string | null>(null);
  const [restarted, setRestarted] = useState(false);
  const agents = snapshot?.agents ?? [];
  const projects = useMemo(() => projectsFor(agents), [agents]);
  const visible = useMemo(() => filterAgents(agents, project, search, attention), [agents, project, search, attention]);
  const active = agents.filter(isLive).length;
  const needsAttention = agents.filter((a) => ["needs_attention", "failed", "interrupted"].includes(a.state)).length;
  const chosen = visible.find((a) => a.id === selected);
  const chosenReviews = chosen?.workspace ? (reviews ?? []).filter((r) => r.workspace === chosen.workspace && r.harness === chosen.harness && r.status === "pending") : [];
  let connection = "Live on this computer";
  if (loading) connection = "Connecting";
  if (stale) connection = "Reconnecting";
  let contextStatus = "Off · set up shared context";
  if (context.enabled === null) contextStatus = "Checking availability";
  else if (context.enabled) contextStatus = "Runtime enabled · access by project";
  let emptyHeading = "Your next project starts here";
  let emptyCopy = "Give an agent a task, follow its progress, and bring in more agents when the work grows.";
  if (!snapshot) {
    emptyHeading = "Connect to your local Guard";
    emptyCopy = "Swarm needs the local agent service to show what is running.";
  } else if (agents.length) {
    emptyHeading = "No agents in this view";
    emptyCopy = "Try another project or clear your search and attention filter.";
  }
  useEffect(() => {
    if (snapshot && previousEpoch.current && previousEpoch.current !== snapshot.epoch) { setRestarted(true); setSelected(null); }
    if (snapshot) previousEpoch.current = snapshot.epoch;
  }, [snapshot?.epoch]);
  function closeDetails() {
    const button = stageRef.current?.querySelector<HTMLButtonElement>("button[aria-pressed=true]");
    setSelected(null);
    (button ?? stageRef.current?.querySelector<HTMLInputElement>('input[aria-label="Search agents and projects"]'))?.focus();
  }
  let emptyAction = awayNoticeShown ? null : <button type="button" className="swarm-button" onClick={refresh}>Reconnect</button>;
  if (snapshot && agents.length) emptyAction = <button type="button" className="swarm-button" onClick={() => { setSearch(""); setProject(null); setAttention(false); }}>Clear filters</button>;
  else if (snapshot) emptyAction = <button type="button" className="swarm-button swarm-button--primary" disabled={stale} onClick={() => setComposing(true)}><HiMiniPlus />{onEnroll ? "Start your first local task" : "Start your first agent"}</button>;
  let stage = <div className="swarm-empty"><div className="swarm-empty-icon"><HiMiniCommandLine aria-hidden="true" /></div><span className="swarm-eyebrow">ROOM FOR YOUR NEXT IDEA</span><h2>{emptyHeading}</h2><p>{emptyCopy}</p>{emptyAction}</div>;
  if (loading && !snapshot) stage = <div className="swarm-empty" role="status"><div className="swarm-empty-icon"><HiMiniArrowPath aria-hidden="true" /></div><h2>Finding your agents</h2><p>Checking recognized CLIs on this computer…</p></div>;
  else if (visible.length) stage = <AgentMap agents={visible} selected={selected} onSelect={setSelected} context={context} mode={mode} />;
  return <div className="swarm-workspace">
    <header className="swarm-header"><div><div className="swarm-eyebrow"><span className="swarm-mark" aria-hidden="true"><i /><i /><i /></span>LOCAL AGENT WORKSPACE</div><h1>Swarm<span className="swarm-heading-dot">.</span></h1><p>One place to follow the work. Every agent, every project.</p></div>
      <div className="swarm-header-actions"><span className={`swarm-connection ${stale ? "is-stale" : ""}`}><i aria-hidden="true" />{connection}</span>
        {onEnroll && <button type="button" className="swarm-button" disabled={!snapshot || stale} onClick={() => setComposing(true)}>Start a local task</button>}
        <button type="button" className="swarm-button swarm-button--primary" disabled={!onEnroll && (!snapshot || stale)}
          onClick={() => onEnroll ? onEnroll("") : setComposing(true)}><HiMiniPlus aria-hidden="true" />{onEnroll ? "Add an agent" : "New agent"}</button>
      </div>
    </header>
    <div className="swarm-overview"><div className="swarm-stat"><HiMiniCommandLine aria-hidden="true" /><strong>{snapshot ? active : "—"}</strong><span>Active agents</span></div>
      <button type="button" className={`swarm-stat ${attention ? "is-selected" : ""}`} aria-pressed={attention} onClick={() => setAttention(!attention)}><span className="swarm-attention-symbol" aria-hidden="true">!</span><strong>{snapshot ? needsAttention : "—"}</strong><span>Need attention</span></button>
      <div className="swarm-stat"><HiMiniFolder aria-hidden="true" /><strong>{snapshot ? projects.filter((p) => p.path && p.agents.some(isLive)).length : "—"}</strong><span>Active projects</span></div>
      <button type="button" className="swarm-context-summary" onClick={() => onNavigate("/cigar")}><HiMiniCircleStack aria-hidden="true" /><span><strong>CIGAR context</strong><small>{contextStatus}</small></span><span aria-hidden="true">↗</span></button>
    </div>
    {error && !awayNoticeShown ? <div className="swarm-banner swarm-banner--error" role="status"><span>{error}{snapshot ? " Showing the last confirmed agents." : ""}</span><button type="button" onClick={refresh}>Reconnect</button></div> : null}
    {restarted ? <div className="swarm-banner" role="status"><span>Guard restarted. Previous tasks have not been relaunched. Check each agent before sending new work.</span><button type="button" onClick={() => setRestarted(false)}>Dismiss</button></div> : null}
    <div className={`swarm-body ${chosen ? "has-inspector" : ""}`}>
      <nav className="swarm-project-rail" aria-label="Swarm projects"><div className="swarm-rail-heading">PROJECTS<span>{projects.length}</span></div><button type="button" className={!project ? "is-selected" : ""} aria-pressed={!project} onClick={() => setProject(null)}><HiMiniSquares2X2 aria-hidden="true" /><span>All projects</span><b>{agents.length}</b></button>
        {projects.map((p) => <button type="button" key={p.id} className={project === p.id ? "is-selected" : ""} aria-pressed={project === p.id} onClick={() => setProject(p.id)} title={p.path ?? "Project not reported"}><HiMiniFolder aria-hidden="true" /><span>{p.name}</span><b>{p.agents.length}</b></button>)}
        <div className="swarm-rail-note"><HiMiniComputerDesktop aria-hidden="true" /><strong>Your computer</strong><p>CLI processes visible to your account. Agents started here include task output and controls.</p><button type="button" className="swarm-text-button" onClick={() => onNavigate("/protect")}>Manage apps ↗</button></div>
      </nav>
      <section className="swarm-canvas" aria-label="Swarm agents"><div className="swarm-toolbar"><label className="swarm-search"><HiMiniMagnifyingGlass aria-hidden="true" /><input aria-label="Search agents and projects" placeholder="Find an agent or task…" value={search} onChange={(e) => setSearch(e.target.value)} /></label>
        <div className="swarm-view-toggle" role="group" aria-label="Agent view"><button type="button" aria-pressed={mode === "map"} onClick={() => setMode("map")} aria-label="Map view"><HiMiniSquares2X2 aria-hidden="true" /><span>Map</span></button><button type="button" aria-pressed={mode === "list"} onClick={() => setMode("list")} aria-label="List view"><HiMiniListBullet aria-hidden="true" /><span>List</span></button></div><button type="button" className="swarm-icon-button" onClick={refresh} aria-label="Refresh agents"><HiMiniArrowPath /></button>
      </div>
      {attention ? <div className="swarm-filter-note">Showing agents that need attention<button type="button" onClick={() => setAttention(false)}>Show all</button></div> : null}
      <div ref={stageRef}>
        <Suspense fallback={<div className="swarm-empty" role="status"><p>Loading Swarm…</p></div>}>{stage}</Suspense>
      </div>
      {snapshot ? <footer className="swarm-coverage"><span><i aria-hidden="true" />{snapshot.discovery.detail}{snapshot.discovery.limited ? " Discovery is limited to the first 256 processes." : ""}</span><span>{visible.length} shown</span></footer> : null}
      </section>
      {chosen && snapshot ? <Suspense fallback={<aside className="swarm-inspector" aria-label="Agent details"><p>Loading agent details…</p></aside>}><AgentInspector onEnroll={onEnroll} key={`${snapshot.epoch}:${chosen.id}`} agent={chosen} epoch={snapshot.epoch} stale={stale} onClose={closeDetails} onRefresh={refresh} onAccepted={acceptAgent} onNavigate={onNavigate} context={context} reviews={chosenReviews} onOpenRequest={onOpenRequest} /></Suspense> : null}
    </div>
    <div className="swarm-bottom-note"><span>Managed agents accept instructions here. Observed agents stay in their own apps.</span><button className="swarm-text-button" type="button" onClick={() => onNavigate("/inbox")}>{reviews === null ? "Open Guard reviews" : `${reviews.length} Guard reviews`} ↗</button></div>
    {composing && snapshot ? <Suspense fallback={null}><AgentComposer snapshot={snapshot} stale={stale} initialProject={project && project !== UNKNOWN_PROJECT ? project : ""} onClose={() => setComposing(false)} onNavigate={onNavigate} onLaunched={(agent) => { acceptAgent(agent); setSelected(agent.id); setComposing(false); setProject(null); setSearch(""); setAttention(false); refresh(); }} /></Suspense> : null}
  </div>;
}
