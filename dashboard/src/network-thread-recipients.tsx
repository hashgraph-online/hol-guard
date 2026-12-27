import { ActionButton } from "./approval-center-primitives";
import type { ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { name } from "./network-thread-transcript";

export type Recipient = Pick<ContextWorkspaceScope, "app" | "scope_id">;

export function ThreadRecipients({ projects, sessions, recipients, change }: {
  projects: ContextWorkspaceScope[];
  sessions: Map<string, string>;
  recipients: Recipient[];
  change: (next: Recipient[]) => void;
}) {
  const order = recipients.map((p) => p.scope_id);
  const replyOrder = (p: ContextWorkspaceScope) => {
    const index = order.indexOf(p.scope_id);
    return index < 0 ? order.length : index;
  };
  const team = ["grok-bot", "muse-cloud", "codex"].flatMap((app) => projects.filter((p) => p.app === app));
  const folders = [...new Set(projects.map((p) => p.workspace))];
  const folderName = (path: string) =>
    path.split(path.startsWith("/") ? "/" : /[\\/]/).filter(Boolean).pop() || path;
  function projectLabel(path: string) {
    const label = folderName(path);
    return folders.some((other) => other !== path && folderName(other) === label) ? path : label;
  }
  const multiple = new Set(projects.map((p) => p.app)).size < projects.length;

  function toggle({ app, scope_id }: Recipient) {
    const next = recipients.slice();
    const index = next.findIndex((p) => p.app === app);
    if (index < 0) next.push({ app, scope_id });
    else if (next[index].scope_id === scope_id) next.splice(index, 1);
    else next[index] = { app, scope_id };
    change(next);
  }

  return (
    <>
      {team.length === 3 && new Set(team.map((p) => p.app)).size === 3 && !order.length && (
        <ActionButton variant="outline" onClick={() => change(team)}>
          Ask Grok Bot, Muse and Codex
        </ActionButton>
      )}
      {folders.length > 0 && (
        <details className="text-sm text-slate-600">
          <summary className="cursor-pointer break-all py-1">
            {folders.length === 1 ? <>Project · <bdi>{folderName(folders[0])}</bdi></> : "Show project folders"}
          </summary>
          {folders.map((folder) => <bdi key={folder} className="block break-all">{folder}</bdi>)}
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
                <span className={folders.length === 1 ? "sr-only" : "break-all"}> · <bdi>{projectLabel(p.workspace)}</bdi></span>
              </span>
            </label>
          );
        })}
      </div>
    </>
  );
}
