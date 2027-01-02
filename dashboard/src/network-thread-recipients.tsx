import { useLayoutEffect, useRef } from "react";
import { ActionButton } from "./approval-center-primitives";
import type { ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { destination, name } from "./network-thread-transcript";

export type Recipient = Pick<ContextWorkspaceScope, "app" | "scope_id">;

export function localAlternative(choices: Recipient[], chats: Recipient[], targets: Map<string, string>, source?: string) {
  const team = choices.filter(p => !chats.some(chat => chat.scope_id === p.scope_id));
  if (!team.length || !team.every(p => targets.get(p.scope_id))) return;
  if (source && !team.some(p => p.scope_id === source)) return;
  return { team, label: "Continue with " + team.map(p => name(p.app)).join(" and ") + " only" };
}

export const folderName = (path: string) =>
  path.split(path.startsWith("/") ? "/" : /[\\/]/).filter(Boolean).pop() || path;

export function useConfirmedTeam(team: Recipient[] | undefined, choose: (team: Recipient[]) => boolean) {
  const applied = useRef<Recipient[] | undefined>(undefined);
  useLayoutEffect(() => {
    if (team && applied.current !== team && choose(team)) applied.current = team;
  }, [team, choose]);
}

export function ThreadRecipients({ projects, sessions, recipients, change, connecting, offset = 0 }: {
  offset?: number;
  connecting: boolean;
  projects: ContextWorkspaceScope[];
  sessions: Map<string, string>;
  recipients: Recipient[];
  change: (next: Recipient[]) => void;
}) {
  const apps = [...new Set(projects.map((p) => p.app))];
  const position = (app: string) => recipients.findIndex((p) => p.app === app);
  const rank = (app: string) => position(app) < 0 ? recipients.length : position(app);
  const team = ["grok-bot", "muse-cloud", "codex"].flatMap((app) => projects.filter((p) => p.app === app));
  const folders = [...new Set(projects.map((p) => p.workspace))];
  if (!projects.length) return null;
  function projectLabel(path: string) {
    const label = folderName(path);
    return folders.some((other) => other !== path && folderName(other) === label) ? path : label;
  }

  function choose(app: string, project?: Recipient) {
    const next = recipients.slice();
    const index = position(app);
    if (project) next[index < 0 ? next.length : index] = { app, scope_id: project.scope_id };
    else if (index >= 0) next.splice(index, 1);
    change(next);
  }

  return (
    <fieldset disabled={connecting} className="min-w-0 space-y-2">
      {team.length === 3 && new Set(team.map((p) => p.app)).size === 3 && !recipients.length && (
        <ActionButton variant="outline" onClick={() => change(team)}>
          Ask Grok Bot, Muse and Codex
        </ActionButton>
      )}
      <div className="flex flex-wrap gap-2">
        {[...apps].sort((a, b) => rank(a) - rank(b)).map((app) => {
          const options = projects.filter((p) => p.app === app);
          const index = position(app);
          const chosen = options.find((p) => p.scope_id === recipients[index]?.scope_id);
          const project = chosen ?? (options.length === 1 ? options[0] : undefined);
          const label = project && sessions.get(project.scope_id) === `start:${app}` ? `Start ${name(app)}` : destination(app);
          return (
            <div key={app} className={`flex min-w-0 max-w-full flex-wrap items-center rounded-xl border text-sm focus-within:ring-2 focus-within:ring-blue-700 ${
              chosen ? "border-blue-400 bg-blue-50 text-blue-900" : "border-slate-200"
            }`}>
              {project ? (
                <label className="flex min-h-11 min-w-0 cursor-pointer items-center gap-2 px-3 py-2">
                  <input type="checkbox" checked={!!chosen} onChange={event => {
                    if (chosen && options.length > 1) event.currentTarget.closest("label")?.parentElement?.querySelector("select")?.focus();
                    choose(app, chosen ? undefined : project);
                  }} />
                  <span className="min-w-0 break-words">
                    {chosen && offset + index + 1 + ". "}{label}
                    <span className={folders.length === 1 || options.length > 1 ? "sr-only" : "break-all"}>
                      {" · "}<bdi>{projectLabel(project.workspace)}</bdi>
                    </span>
                  </span>
                </label>
              ) : <span className="pl-3">{label}</span>}
              {options.length > 1 && (
                <select
                  aria-label={"Project for " + name(app)}
                  className="min-h-11 min-w-0 max-w-full flex-1 cursor-pointer bg-transparent px-2"
                  value={chosen?.scope_id ?? ""}
                  onChange={(event) => choose(app, options.find((p) => p.scope_id === event.target.value))}
                >
                  <option value="" disabled>Choose project</option>
                  {options.map((p) => <option key={p.scope_id} value={p.scope_id}>{projectLabel(p.workspace)}</option>)}
                </select>
              )}
            </div>
          );
        })}
      </div>
      {recipients.length > 1 && recipients.every(p => projects.some(project =>
        project.app === p.app && project.scope_id === p.scope_id)) && (
        <label className="flex flex-wrap items-center gap-2 text-sm">
          Who goes first?
          <select
            className="min-h-11 max-w-full rounded-lg border border-slate-300 bg-white px-3"
            value={recipients[0].app}
            onChange={event => {
              const first = recipients.find(p => p.app === event.target.value);
              if (first) change([first, ...recipients.filter(p => p !== first)]);
            }}
          >
            {apps.filter(app => position(app) >= 0).map(app => (
              <option key={app} value={app}>{name(app)}</option>
            ))}
          </select>
        </label>
      )}
      {connecting && <p className="text-sm">Finish setup or disconnect the agent before changing who replies.</p>}
      <details className="text-sm text-slate-600">
        <summary className="cursor-pointer break-all py-1">
          {folders.length === 1 ? <>Project · <bdi>{folderName(folders[0])}</bdi></> : "Show project folders"}
        </summary>
        {folders.map((folder) => <bdi key={folder} className="block break-all">{folder}</bdi>)}
      </details>
    </fieldset>
  );
}

export function DeliveryReview({ missing, full, occupied, fresh, retry, names, hasNote, remote }: {
  missing: Recipient[]; full: boolean; occupied: number; fresh: Recipient[]; retry: () => void;
  names: string[]; hasNote: boolean; remote: boolean;
}) {
  return <>
    {missing.map((p) => (
      <div key={p.scope_id} className="rounded-lg bg-amber-50 p-3">
        <p role="status">Waiting for {name(p.app)} to check in</p>
      </div>
    ))}
    {full && (
      <p role="status">Close {occupied + fresh.length - 8 === 1 ? "one agent session" : "two agent sessions"} to start another request.{" "}
        <button type="button" className="underline" onClick={retry}>Check again</button>
      </p>
    )}
    {fresh.length > 0 && (
      <p className="text-sm">Guard starts {fresh.map((p) => name(p.app)).join(" and ")} for this request only. {fresh.some((p) => p.app === "codex") && "Codex uses the default login. "}Your plan’s limits apply.</p>
    )}
    <p className="text-sm">
      {names.join(" → ")} will receive your request{hasNote && (names.length === 1 ? " and the note" : ", the note")}{names.length > 1 && " and shared replies"}.{" "}
      {remote && "Cloud providers can see what you share."}
    </p>
    {missing.length > 0 && (
      <p>Queue only for bots that already check Guard. This won’t wake them. Closing Guard or disconnecting ends the wait.</p>
    )}
  </>;
}
