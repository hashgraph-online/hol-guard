import { w as workspaceForSwarmAgent, u as usesPromptContext } from "./swarm-handoff-BIqKreGh.js";
const UNKNOWN_PROJECT = "@unknown";
const stateLabel = {
  starting: "Starting",
  running: "Working",
  observed: "App running",
  awaiting_input: "Ready for direction",
  needs_attention: "Needs attention",
  completed: "Completed",
  failed: "Failed",
  stopping: "Stopping",
  stopped: "Stopped",
  interrupted: "Interrupted"
};
function isLive(agent) {
  return ["starting", "running", "observed", "awaiting_input", "needs_attention", "stopping"].includes(agent.state);
}
function folderName(path) {
  return path.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || path;
}
function projectsFor(agents) {
  const projects = /* @__PURE__ */ new Map();
  for (const agent of agents) {
    const key = agent.workspace || UNKNOWN_PROJECT;
    if (!projects.has(key)) projects.set(key, { id: key, name: agent.workspace ? folderName(agent.workspace) : "Unassigned", path: agent.workspace, agents: [] });
    projects.get(key).agents.push(agent);
  }
  return [...projects.values()].sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
}
function filterAgents(agents, project, search, attentionOnly) {
  const query = search.trim().toLocaleLowerCase();
  return agents.filter((agent) => (!project || (agent.workspace || UNKNOWN_PROJECT) === project) && (!attentionOnly || ["needs_attention", "failed", "interrupted"].includes(agent.state)) && (!query || [agent.label, agent.task, agent.workspace, agent.harness].some((s) => s?.toLocaleLowerCase().includes(query))));
}
function contextFor(agent, enabled, scopes) {
  if (enabled === null || enabled && scopes === null) return { label: "Context unknown", detail: "CIGAR could not be checked. Refresh or open Context.", available: false };
  if (!enabled) return { label: "CIGAR off", detail: "CIGAR is off. Agents can still work using their own context.", available: false };
  const workspace = workspaceForSwarmAgent(agent.id, agent.workspace);
  const matches = scopes?.filter((s) => !s.revoked && s.workspace === workspace);
  const scope = matches?.find((s) => s.app === "dashboard") ?? matches?.find((s) => s.app === agent.harness);
  if (!scope) return { label: "Choose project context", detail: "No files have been picked for this project. Connected prompt hooks can still find matching project files automatically. Add the project to choose its files and preview the context.", available: false };
  const connection = usesPromptContext(agent.harness) ? "With Guard connected in App setup, new prompts receive project context. A running turn keeps its existing context." : "Each MCP connection still needs pairing in CIGAR.";
  return { label: "Project context ready", detail: `${scope.sources.length} approved ${scope.sources.length === 1 ? "source" : "sources"}${scope.sharing?.notes.read ? "; shared notes enabled" : ""}. ${connection} A project grant does not confirm this agent has used it.`, available: true };
}
function relativeTime(at, now = Date.now()) {
  const seconds = Math.max(0, Math.floor((now - at) / 1e3));
  if (seconds < 5) return "just now";
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  return `${Math.floor(seconds / 3600)}h ago`;
}
function withAcceptedAgents(next, accepted) {
  let kept = false;
  const agents = next.agents.map((agent) => {
    const newer = accepted.get(agent.id);
    if (!newer) return agent;
    if (newer.revision > agent.revision) {
      kept = true;
      return newer;
    }
    accepted.delete(agent.id);
    return agent;
  });
  for (const [id, newer] of accepted) {
    if (next.agents.some((agent) => agent.id === id)) continue;
    if (next.observed_at_ms < newer.updated_at_ms) {
      kept = true;
      agents.push(newer);
    } else accepted.delete(id);
  }
  return kept ? { ...next, agents } : next;
}
export {
  UNKNOWN_PROJECT as U,
  contextFor as c,
  filterAgents as f,
  isLive as i,
  projectsFor as p,
  relativeTime as r,
  stateLabel as s,
  withAcceptedAgents as w
};
