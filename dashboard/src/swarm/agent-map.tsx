import { HiMiniCommandLine } from "react-icons/hi2";
import type { ContextWorkspaceScope } from "../context-assistance/workspaces-api";
import { contextFor, projectsFor, stateLabel } from "./model";
import { goalOf } from "./work";
import type { Agent } from "./types";

export type AgentMapProps = { agents: Agent[]; selected: string | null; onSelect: (id: string) => void;
  context: { enabled: boolean | null; scopes: ContextWorkspaceScope[] | null }; mode: "map" | "list" };

export function AgentMap({ agents, selected, onSelect, context, mode }: AgentMapProps) {
  return <div className={`swarm-stage swarm-stage--${mode}`} aria-label={mode === "map" ? "Agent grid by project" : "Agent list by project"}>
    {projectsFor(agents).map((project) => <section className="swarm-lane" key={project.id} aria-label={`${project.name} agents`}>
      <div className="swarm-project-anchor">
        <h2 title={project.name}>{project.name}</h2><p title={project.path ?? undefined}>{project.path ?? "These agents did not report a folder"}</p>
        <span className="swarm-project-count">{project.agents.length}</span>
      </div>
      <div className="swarm-node-grid">{project.agents.map((agent) => {
        const cigar = contextFor(agent, context.enabled, context.scopes);
        return <button type="button" className={`swarm-node ${selected === agent.id ? "is-selected" : ""}`} key={agent.id}
          aria-pressed={selected === agent.id} aria-label={`${agent.label}: ${goalOf(agent.task) ?? "Observed app"}, ${stateLabel[agent.state]}`}
          aria-describedby={agent.activity ? `swarm-latest-${agent.id}` : undefined}
          onClick={() => onSelect(agent.id)}>
          <div className="swarm-node-top"><span className="swarm-agent-icon"><HiMiniCommandLine aria-hidden="true" /></span>
            <strong>{agent.label}</strong><span className={`swarm-status swarm-status--${agent.state}`}><i aria-hidden="true" />{stateLabel[agent.state]}</span></div>
          <p className="swarm-task">{goalOf(agent.task) ?? "Work is happening in its app"}</p>
          {agent.blocked?.length ? <p className="swarm-access">File tools can’t open {agent.blocked.length} {agent.blocked.length === 1 ? "path" : "paths"}</p> : null}
          {agent.activity ? <p id={`swarm-latest-${agent.id}`} className="swarm-latest" title={agent.activity}><HiMiniCommandLine aria-hidden="true" /><span>{agent.activity}</span></p> : null}
          <div className="swarm-node-foot"><span>{cigar.label}{agent.context_calls > 0 ? ` · ${agent.context_calls} past calls` : ""}</span>
            <span>{agent.origin === "managed" ? "Started here" : "Started in its own app"}</span></div>
        </button>;
      })}</div>
    </section>)}
  </div>;
}
