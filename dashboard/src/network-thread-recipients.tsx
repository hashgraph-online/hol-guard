import { ActionButton } from "./approval-center-primitives";
import type { ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { name } from "./network-thread-transcript";

export function ThreadRecipients({ projects, sessions, order, change }: {
  projects: ContextWorkspaceScope[];
  sessions: Map<string, string>;
  order: string[];
  change: (order: string[]) => void;
}) {
  const replyOrder = (p: ContextWorkspaceScope) => {
    const index = order.indexOf(p.scope_id);
    return index < 0 ? order.length : index;
  };
  const team = ["grok-bot", "muse-cloud", "codex"].flatMap((app) => projects.filter((p) => p.app === app));
  const sharedFolder = projects.every((p) => p.workspace === projects[0].workspace) && projects[0]?.workspace;
  const multiple = new Set(projects.map((p) => p.app)).size < projects.length;

  function toggle(project: ContextWorkspaceScope) {
    const id = project.scope_id;
    if (order.includes(id)) return change(order.filter((other) => other !== id));
    const previous = projects.find((p) => p.app === project.app && order.includes(p.scope_id));
    change(previous ? order.map((other) => other === previous.scope_id ? id : other) : [...order, id]);
  }

  return (
    <>
      {team.length === 3 && new Set(team.map((p) => p.app)).size === 3 && !order.length && (
        <ActionButton variant="outline" onClick={() => change(team.map((p) => p.scope_id))}>
          Ask Grok Bot, Muse and Codex
        </ActionButton>
      )}
      {sharedFolder && (
        <details className="text-sm text-slate-600">
          <summary className="cursor-pointer break-all py-1">
            Project · <bdi>{sharedFolder.split(sharedFolder.startsWith("/") ? "/" : /[\\/]/).filter(Boolean).pop() || sharedFolder}</bdi>
          </summary>
          <bdi className="break-all">{sharedFolder}</bdi>
        </details>
      )}
      {multiple && <p className="text-sm">Choose one project per app. Picking another switches projects.</p>}
      <div className="flex flex-wrap gap-2">
        {[...projects].sort((a, b) => replyOrder(a) - replyOrder(b)).map((p) => {
          const id = p.scope_id;
          const index = order.indexOf(id);
          return (
            <label
              key={id}
              className={`flex min-h-11 min-w-0 cursor-pointer items-center gap-2 rounded-xl border px-3 py-2 text-sm ${
                index >= 0 ? "border-blue-400 bg-blue-50 text-blue-900" : "border-slate-200"
              }`}
            >
              <input
                type="checkbox"
                checked={index >= 0}
                onChange={() => toggle(p)}
              />
              <span className="min-w-0 break-words">
                {index >= 0 && index + 1 + ". "}
                {sessions.get(id) === "start:codex" ? "Start Codex" : name(p.app)}
                <span className={sharedFolder ? "sr-only" : "break-all"}> · <bdi>{p.workspace}</bdi></span>
              </span>
            </label>
          );
        })}
      </div>
    </>
  );
}
