import { useEffect, useRef, useState } from "react";
import { HiMiniArrowUp, HiMiniCircleStack, HiMiniCommandLine, HiMiniXMark } from "react-icons/hi2";
import type { ContextWorkspaceScope } from "../context-assistance/workspaces-api";
import { setSwarmContextTarget } from "../context-assistance/swarm-handoff";
import type { GuardApprovalRequest } from "../guard-types";
import { directAgent, RejectedAction } from "./api";
import { Activity } from "./activity";
import { contextFor, stateLabel } from "./model";
import type { Agent, AgentAction } from "./types";

type PendingAction = { agent: Agent; epoch: string; action: AgentAction; text: string | null; id: string };
const pendingActions = new Map<string, PendingAction>();
// Inspectors open now; one closed and reopened mid-request must still learn
// how that request ended.
const settledListeners = new Set<(key: string, request: PendingAction, accepted: boolean) => void>();

function settle(key: string, request: PendingAction, accepted: boolean) {
  pendingActions.delete(key);
  settledListeners.forEach((listener) => listener(key, request, accepted));
}

type Props = { onEnroll?: (ref: string) => void; agent: Agent; epoch: string; stale: boolean; onClose: () => void; onRefresh: () => void; onAccepted: (agent: Agent) => void; onNavigate: (path: string) => void;
  reviews: GuardApprovalRequest[]; onOpenRequest: (id: string) => void;
  context: { enabled: boolean | null; scopes: ContextWorkspaceScope[] | null } };

export function AgentInspector({ onEnroll, agent, epoch, stale, onClose, onRefresh, onAccepted, onNavigate, context, reviews, onOpenRequest }: Props) {
  const [draft, setDraft] = useState(() => pendingActions.get(`${epoch}:${agent.id}:message`)?.text ?? "");
  const [busy, setBusy] = useState(false);
  const [confirmStop, setConfirmStop] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState(() => new URLSearchParams(window.location.search).get("panel") === "context" ? "Context" : "Activity");
  const panel = useRef<HTMLElement>(null);
  const alive = useRef(true);
  const pendingKey = `${epoch}:${agent.id}`;
  const pendingFor = (action: AgentAction) => pendingActions.get(`${pendingKey}:${action}`) ?? null;
  const pendingMessage = pendingFor("message");
  const pendingInterrupt = pendingFor("interrupt");
  const pendingStop = pendingFor("stop");
  const [, setSettled] = useState(0);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  useEffect(() => {
    const listener = (key: string, request: PendingAction, accepted: boolean) => {
      if (!key.startsWith(`${pendingKey}:`)) return;
      // An accepted instruction must not stay in the box to be sent twice.
      if (accepted && request.action === "message") setDraft((current) => (current === request.text ? "" : current));
      setSettled((count) => count + 1);
    };
    settledListeners.add(listener);
    return () => { settledListeners.delete(listener); };
  }, [pendingKey]);
  useEffect(() => {
    if (window.matchMedia("(max-width: 1050px)").matches) panel.current?.scrollIntoView({ block: "start", behavior: "instant" });
  }, []);
  useEffect(() => { setDraft(pendingActions.get(`${epoch}:${agent.id}:message`)?.text ?? ""); setNotice(null); setError(null); setConfirmStop(false); }, [agent.id, epoch]);
  const cigar = contextFor(agent, context.enabled, context.scopes);
  async function act(action: AgentAction) {
    if (busy || stale) return;
    const existing = pendingFor(action);
    if (!existing && action === "message" && pendingMessage) return;
    setBusy(true); setError(null); setNotice(null);
    const request = existing ?? { agent, epoch, action, text: action === "message" ? draft : null, id: crypto.randomUUID() };
    pendingActions.set(`${pendingKey}:${action}`, request);
    try {
      const updated = await directAgent(request.agent, request.epoch, request.action, request.text, request.id);
      settle(`${pendingKey}:${action}`, request, true);
      onAccepted(updated);
      if (!alive.current) return;
      if (action === "message") setDraft("");
      let message = "Instruction accepted by the agent service.";
      if (action === "stop") message = "Stop requested. Waiting for the process to exit.";
      else if (action === "interrupt") message = "Interruption requested.";
      setNotice(message);
      setConfirmStop(false); onRefresh();
    } catch (e) {
      if (e instanceof RejectedAction) settle(`${pendingKey}:${action}`, request, false);
      if (alive.current) { setError(e instanceof Error ? e.message : "The action could not be confirmed."); onRefresh(); }
    }
    finally { if (alive.current) setBusy(false); }
  }
  let sendLabel = "Send instruction";
  if (busy) sendLabel = "Sending…";
  else if (pendingMessage) sendLabel = "Check instruction";
  return <aside ref={panel} className="swarm-inspector" aria-label="Agent details">
    <div className="swarm-inspector-heading"><span>AGENT DETAILS</span><button className="swarm-icon-button" type="button" onClick={onClose} aria-label="Close agent details"><HiMiniXMark /></button></div>
    <div className="swarm-inspector-identity"><span className="swarm-agent-icon"><HiMiniCommandLine aria-hidden="true" /></span><div><h2>{agent.label}</h2><span className={`swarm-status swarm-status--${agent.state}`}><i aria-hidden="true" />{stateLabel[agent.state]}</span></div></div>
    <p className="swarm-inspector-task">{agent.task ?? (agent.origin === "observed" ? "This agent was started outside Swarm." : "Previous managed session")}</p>
    <p className="swarm-muted">{agent.detail}</p>
    <div className="swarm-detail-tabs" role="tablist" aria-label="Agent information" onKeyDown={(e) => {
      const names = ["Activity", "Context", "Details"];
      const index = names.indexOf(tab);
      let next = -1;
      if (e.key === "ArrowRight") next = (index + 1) % 3;
      else if (e.key === "ArrowLeft") next = (index + 2) % 3;
      else if (e.key === "Home") next = 0;
      else if (e.key === "End") next = 2;
      if (next >= 0) { e.preventDefault(); setTab(names[next]); e.currentTarget.querySelectorAll<HTMLButtonElement>("button")[next]?.focus(); }
    }}>{["Activity", "Context", "Details"].map((name) => <button key={name} id={`swarm-tab-${name}`} aria-controls={`swarm-panel-${name}`} type="button" role="tab" aria-selected={tab === name} tabIndex={tab === name ? 0 : -1} onClick={() => setTab(name)}>{name}{name === "Context" && agent.context_calls > 0 ? <span>{agent.context_calls}</span> : null}</button>)}</div>
    <div role="tabpanel" id="swarm-panel-Details" aria-labelledby="swarm-tab-Details" hidden={tab !== "Details"}>
    <dl className="swarm-facts"><div><dt>Project</dt><dd>{agent.workspace ?? "Not reported"}</dd></div>
      <div><dt>Control</dt><dd>{agent.origin === "managed" ? "Managed by Swarm" : "In its own app"}</dd></div>
      {agent.model ? <div><dt>Model</dt><dd>{agent.model}</dd></div> : null}
      {agent.origin === "managed" ? <div><dt>File tools can’t open</dt><dd>{agent.blocked?.length ? agent.blocked.join(", ") : "No limits beyond the CLI’s own settings"}</dd></div> : null}
      {agent.pid ? <div><dt>Process</dt><dd>{agent.pid}</dd></div> : null}</dl>
    </div>
    <div role="tabpanel" id="swarm-panel-Activity" aria-labelledby="swarm-tab-Activity" hidden={tab !== "Activity"}>
    {reviews.length ? <section className="swarm-reviews"><h3>{reviews.length} project {reviews.length === 1 ? "review" : "reviews"}</h3><p>Pending Guard actions for this project and app. They may belong to another agent.</p>{reviews.slice(0, 3).map((review) => <button type="button" key={review.request_id} onClick={() => onOpenRequest(review.request_id)}>{review.artifact_name || "Review action"} <span aria-hidden="true">↗</span></button>)}</section> : null}
    <Activity key={agent.id} agent={agent} stale={stale} />
    </div>
    <div role="tabpanel" id="swarm-panel-Context" aria-labelledby="swarm-tab-Context" hidden={tab !== "Context"}>
    <section className="swarm-context-panel"><h3><HiMiniCircleStack aria-hidden="true" />{cigar.label}</h3><p>{cigar.detail}</p>
      {agent.context_calls > 0 ? <p className="swarm-context-count">{agent.context_calls} completed context {agent.context_calls === 1 ? "call" : "calls"} reported by this CLI.</p> : <p>Context use has not been reported for this agent. Hook-injected context is not counted here.</p>}
      <button className="swarm-button swarm-button--primary" type="button" onClick={() => {
        setSwarmContextTarget(agent); onNavigate("/cigar?section=access");
      }}>{cigar.available ? "Manage CIGAR context" : "Add to CIGAR"} <span aria-hidden="true">↗</span></button></section>
    {agent.input_tokens + agent.output_tokens > 0 ? <><dl className="swarm-token-facts"><div><dt>Input tokens</dt><dd>{agent.input_tokens.toLocaleString()}</dd></div><div><dt>Output tokens</dt><dd>{agent.output_tokens.toLocaleString()}</dd></div></dl><p className="swarm-muted">Reported by the CLI for completed turns. These are model tokens, not CIGAR savings.</p></> : null}
    </div>
    {agent.controls.message ? <form className="swarm-direct" onSubmit={(e) => { e.preventDefault(); void act("message"); }}>
      <label htmlFor="swarm-direction">Next instruction</label>
      <textarea id="swarm-direction" value={draft} onChange={(e) => setDraft(e.target.value)} maxLength={16384} rows={3} placeholder="What should it focus on?" disabled={stale || busy || pendingMessage !== null} />
      <p className="swarm-field-help">{agent.state === "running" || agent.state === "starting" ? "Queued after the current turn. Interrupt first to change focus now." : "Continues this agent’s conversation in the same project."}{agent.queued ? ` ${agent.queued} queued.` : ""}</p>
      <button className="swarm-button swarm-button--primary" disabled={!draft.trim() || stale || busy || pendingMessage !== null} type="submit"><HiMiniArrowUp aria-hidden="true" />{sendLabel}</button>
    </form> : agent.origin === "observed" ? <p className="swarm-handoff">Continue in your {agent.label} window to send instructions. Swarm has observation access to this process.</p> : null}
    {error ? <p className="swarm-error" role="alert">{error}</p> : null}
    {notice ? <p className="swarm-muted" role="status">{notice}</p> : null}
    <div className="swarm-inspector-actions">
      {agent.controls.interrupt ? <button className="swarm-button" type="button" disabled={stale || busy || pendingInterrupt !== null} onClick={() => void act("interrupt")}>Interrupt turn</button> : null}
      {agent.controls.stop ? <button className="swarm-button swarm-button--danger" type="button" disabled={stale || busy || pendingStop !== null} onClick={() => setConfirmStop(true)}>Stop agent</button> : null}
      {onEnroll && agent.origin === "managed" && agent.agent_ref && /^sha256:[a-f0-9]{64}$/.test(agent.agent_ref) ?
        <button className="swarm-button" type="button" disabled={stale || busy}
          onClick={() => agent.agent_ref && onEnroll(agent.agent_ref)}>Add to Network</button> : null}
      {agent.origin === "observed" ? <button className="swarm-button" type="button" onClick={() => onNavigate(`/apps/${encodeURIComponent(agent.harness)}`)}>App setup</button> : null}
    </div>
    {pendingMessage && !busy ? <button className="swarm-text-button" disabled={stale} type="button" onClick={() => void act("message")}>Check unconfirmed instruction</button> : null}
    {pendingInterrupt && !busy ? <button className="swarm-text-button" disabled={stale} type="button" onClick={() => void act("interrupt")}>Check unconfirmed interruption</button> : null}
    {pendingStop && !busy ? <button className="swarm-text-button" disabled={stale} type="button" onClick={() => void act("stop")}>Check unconfirmed stop</button> : null}
    {confirmStop ? <div className="swarm-stop-confirm" role="group" aria-label="Confirm stop"><p>Stop this agent and the work it is running? Changes already made to files will remain.</p><button className="swarm-button swarm-button--danger" disabled={stale || busy || pendingStop !== null} type="button" onClick={() => void act("stop")}>Stop this agent</button><button className="swarm-text-button" type="button" disabled={busy} onClick={() => setConfirmStop(false)}>Keep working</button></div> : null}
  </aside>;
}
