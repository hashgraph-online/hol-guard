import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react";
import { HiMiniArrowPath, HiMiniFolder, HiMiniListBullet, HiMiniMagnifyingGlass, HiMiniPlus, HiMiniSquares2X2 } from "react-icons/hi2";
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

function reviewsLabel(reviews: readonly unknown[] | null) {
  if (reviews === null) return "Open Guard reviews";
  return reviews.length === 1 ? "1 Guard review" : `${reviews.length} Guard reviews`;
}

export function SwarmWorkspace({ onEnroll, onNavigate, reviews = null, onOpenRequest }: Props) {
  const { snapshot, loading, error, stale, context, refresh, acceptAgent } = useSwarm();
  // The notice above already says it, and Swarm reads again every few seconds.
  const awayNoticeShown = useGuardAwayNoticeShown();
  const [selected, setSelected] = useState<string | null>(() => new URLSearchParams(window.location.search).get("agent"));
  const [project, setProject] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [attention, setAttention] = useState(false);
  const [mode, setMode] = useState<"map" | "list">("list");
  const [composing, setComposing] = useState(false);
  const stageRef = useRef<HTMLDivElement>(null);
  const previousEpoch = useRef<string | null>(null);
  const [restarted, setRestarted] = useState(false);
  const agents = snapshot?.agents ?? [];
  const projects = useMemo(() => projectsFor(agents), [agents]);
  const visible = useMemo(() => filterAgents(agents, project, search, attention), [agents, project, search, attention]);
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
  let stage = <div className="swarm-empty" role={snapshot ? undefined : "status"}><h2>{emptyHeading}</h2><p>{emptyCopy}</p>{emptyAction}</div>;
  if (loading && !snapshot) stage = <div className="swarm-empty" role="status"><h2>Finding your agents</h2><p>Checking this computer for coding agents…</p></div>;
  else if (visible.length) stage = <AgentMap agents={visible} selected={selected} onSelect={setSelected} context={context} mode={mode} />;
  return <div className="swarm-workspace">
    <header className="swarm-header"><div><h1>Swarm</h1><p>The coding agents running on this computer, grouped by project.</p></div>
      <div className="swarm-header-actions">{onEnroll && <button type="button" className="swarm-button" disabled={!snapshot || stale} onClick={() => setComposing(true)}>Start a local task</button>}
        <button type="button" className="swarm-button swarm-button--primary" disabled={!onEnroll && (!snapshot || stale)}
          onClick={() => onEnroll ? onEnroll("") : setComposing(true)}><HiMiniPlus aria-hidden="true" />{onEnroll ? "Add an agent" : "New agent"}</button>
      </div>
    </header>
    <div className="swarm-overview"><div className="swarm-stat"><strong>{snapshot ? active : "—"}</strong><span>active</span></div>
      <button type="button" className={`swarm-stat ${attention ? "is-selected" : ""}`} aria-pressed={attention} onClick={() => setAttention(!attention)}><strong>{snapshot ? needsAttention : "—"}</strong><span>{needsAttention === 1 ? "needs attention" : "need attention"}</span></button>
      <div className="swarm-stat"><strong>{snapshot ? activeProjects : "—"}</strong><span>{activeProjects === 1 ? "project in use" : "projects in use"}</span></div>
      <button type="button" className="swarm-stat" onClick={() => onNavigate("/cigar")}>CIGAR context: {contextStatus}</button>
      <span className={`swarm-connection ${stale ? "is-stale" : ""}`}><i aria-hidden="true" />{connection}</span>
    </div>
    {error && snapshot && !awayNoticeShown ? <div className="swarm-banner swarm-banner--error" role="status"><span>{error} Showing the last confirmed agents.</span><button type="button" onClick={refresh}>Reconnect</button></div> : null}
    {restarted ? <div className="swarm-banner" role="status"><span>Guard restarted. Previous tasks have not been relaunched. Check each agent before sending new work.</span><button type="button" onClick={() => setRestarted(false)}>Dismiss</button></div> : null}
    <div className={`swarm-body ${chosen ? "has-inspector" : ""}`}>
      <nav className="swarm-project-rail" aria-label="Swarm projects"><h2>Projects</h2><button type="button" className={!project ? "is-selected" : ""} aria-pressed={!project} onClick={() => setProject(null)}><HiMiniSquares2X2 aria-hidden="true" /><span>All projects</span><b>{agents.length}</b></button>
        {projects.map((p) => <button type="button" key={p.id} className={project === p.id ? "is-selected" : ""} aria-pressed={project === p.id} onClick={() => setProject(p.id)} title={p.path ?? "Project not reported"}><HiMiniFolder aria-hidden="true" /><span>{p.name}</span><b>{p.agents.length}</b></button>)}
      </nav>
      <section className="swarm-canvas" aria-label="Swarm agents"><div className="swarm-toolbar"><label className="swarm-search"><HiMiniMagnifyingGlass aria-hidden="true" /><input aria-label="Search agents and projects" placeholder="Search agents and projects" value={search} onChange={(e) => setSearch(e.target.value)} /></label>
        <div className="swarm-view-toggle" role="group" aria-label="Agent view"><button type="button" aria-pressed={mode === "map"} onClick={() => setMode("map")} aria-label="Grid view"><HiMiniSquares2X2 aria-hidden="true" /><span>Grid</span></button><button type="button" aria-pressed={mode === "list"} onClick={() => setMode("list")} aria-label="List view"><HiMiniListBullet aria-hidden="true" /><span>List</span></button></div><button type="button" className="swarm-icon-button" onClick={refresh} aria-label="Refresh agents"><HiMiniArrowPath /></button>
      </div>
      {attention ? <div className="swarm-filter-note">Showing agents that need attention<button type="button" onClick={() => setAttention(false)}>Show all</button></div> : null}
      <div ref={stageRef}>
        <Suspense fallback={<div className="swarm-empty" role="status"><p>Loading agents…</p></div>}>{stage}</Suspense>
      </div>
      {snapshot ? <footer className="swarm-coverage"><span>{snapshot.discovery.detail}{snapshot.discovery.limited ? " Discovery is limited to the first 256 processes." : ""}</span><span>{visible.length} shown</span></footer> : null}
      </section>
      {chosen && snapshot ? <Suspense fallback={<aside className="swarm-inspector" aria-label="Agent details"><p>Loading agent details…</p></aside>}><AgentInspector onEnroll={onEnroll} key={`${snapshot.epoch}:${chosen.id}`} agent={chosen} epoch={snapshot.epoch} stale={stale} onClose={closeDetails} onRefresh={refresh} onAccepted={acceptAgent} onNavigate={onNavigate} context={context} reviews={chosenReviews} onOpenRequest={onOpenRequest} /></Suspense> : null}
    </div>
    <div className="swarm-bottom-note"><span>You can direct agents you start here. Agents started elsewhere stay in their own apps.</span><div><button className="swarm-text-button" type="button" onClick={() => onNavigate("/protect")}>Manage apps</button><button className="swarm-text-button" type="button" onClick={() => onNavigate("/inbox")}>{reviewsLabel(reviews)}</button></div></div>
    {composing && snapshot ? <Suspense fallback={null}><AgentComposer snapshot={snapshot} stale={stale} initialProject={project && project !== UNKNOWN_PROJECT ? project : ""} onClose={() => setComposing(false)} onNavigate={onNavigate} onLaunched={(agent) => { acceptAgent(agent); setSelected(agent.id); setComposing(false); setProject(null); setSearch(""); setAttention(false); refresh(); }} /></Suspense> : null}
  </div>;
}
