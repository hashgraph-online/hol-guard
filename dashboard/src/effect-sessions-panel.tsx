import { useEffect, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import type { EffectSession, EffectSessionChanges } from "./effect-sessions-api";
import { fetchEffectSessions } from "./effect-sessions-api";

/** How many sessions the panel shows, newest first. */
const SHOWN_SESSIONS = 5;
/** How many hosts a session names before the rest are only counted. */
const NAMED_HOSTS = 3;

const PATH_CLASS: Record<string, string> = {
  workspace: "workspace files",
  repository_metadata: "Git metadata files",
  harness_configuration: "agent settings files",
};

function plural(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`;
}

function total(values: Record<string, number>): number {
  return Object.values(values).reduce((sum, value) => sum + value, 0);
}

function bytes(count: number): string {
  if (count < 1024) return plural(count, "byte", "bytes");
  if (count < 1024 * 1024) return `${(count / 1024).toFixed(1)} KB`;
  return `${(count / (1024 * 1024)).toFixed(1)} MB`;
}

function hosts(session: EffectSession): string | null {
  const reached = Object.entries(session.hosts).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  if (reached.length === 0) return null;
  const named = reached.slice(0, NAMED_HOSTS).map(([host]) => host).join(", ");
  const more = reached.length > NAMED_HOSTS ? ` and ${reached.length - NAMED_HOSTS} more` : "";
  const connections = plural(total(session.crossings), "connection", "connections");
  return `Reached ${plural(reached.length, "host", "hosts")} over ${connections}: ${named}${more}.`;
}

function changed(changes: EffectSessionChanges | null): string | null {
  if (changes == null || changes.calls === 0) return null;
  const parts = Object.entries(changes.paths).map(([name, split]) => {
    const label = PATH_CLASS[name] ?? `${name} files`;
    return `${split.created + split.replaced} ${label} (${split.created} new, ${split.replaced} replaced or removed)`;
  });
  return `Changed ${parts.join("; ")} in ${plural(changes.calls, "contained call", "contained calls")}.`;
}

function title(session: EffectSession): string {
  if (session.firstMs == null) return "Session with no network use";
  return `Session started ${new Date(session.firstMs).toLocaleString()}`;
}

function SessionRow(props: { session: EffectSession }) {
  const { session } = props;
  const refused = total(session.refusals);
  const held = total(session.effects);
  const lines = [
    hosts(session),
    refused > 0 ? `Guard refused ${plural(refused, "connection", "connections")}.` : null,
    held > 0 ? `Guard held ${plural(held, "effect", "effects")} for review.` : null,
    session.sent + session.received > 0 ? `Sent ${bytes(session.sent)}, received ${bytes(session.received)}.` : null,
    changed(session.changes),
    session.changes != null && session.changes.unsettled > 0
      ? `${plural(session.changes.unsettled, "path was", "paths were")} kept before a run and not yet narrowed to what it changed.`
      : null,
  ].filter((line): line is string => line != null);
  const id = session.session || session.journal || "";
  return (
    <li className="space-y-1 rounded-lg border border-slate-200 p-3 text-sm">
      <p className="flex flex-wrap items-baseline justify-between gap-2 text-brand-dark">
        <span className="font-semibold">{title(session)}</span>
        {id ? <span className="font-mono text-xs text-brand-dark/70">{id.slice(0, 12)}</span> : null}
      </p>
      {lines.length === 0
        ? <p className="text-brand-dark/75">No connections and no journaled changes.</p>
        : lines.map((line) => <p key={line} className="text-brand-dark/85">{line}</p>)}
    </li>
  );
}

function newestFirst(sessions: EffectSession[]): EffectSession[] {
  return [...sessions].sort((a, b) => (b.lastMs ?? 0) - (a.lastMs ?? 0));
}

/** What recent agent sessions did through Guard's box. Renders nothing while there are none. */
export function EffectSessionsPanel(props: { load?: typeof fetchEffectSessions; initial?: EffectSession[] }) {
  const [sessions, setSessions] = useState<EffectSession[]>(props.initial ?? []);
  const [error, setError] = useState<string | null>(null);
  const [generation, setGeneration] = useState(0);
  const load = props.load ?? fetchEffectSessions;
  useEffect(() => {
    let alive = true;
    load().then((next) => {
      if (!alive) return;
      setSessions(next);
      setError(null);
    }, (failure: unknown) => {
      if (alive) setError(failure instanceof Error ? failure.message : "Session effects could not be loaded.");
    });
    return () => {
      alive = false;
    };
  }, [load, generation]);
  if (sessions.length === 0 && error == null) return null;
  const ordered = newestFirst(sessions);
  const hidden = ordered.length - SHOWN_SESSIONS;
  return (
    <section className="space-y-3" aria-labelledby="effect-sessions-title">
      <h2 id="effect-sessions-title" className="text-lg font-semibold text-brand-dark">What agent sessions did</h2>
      <p className="max-w-prose text-sm leading-6 text-brand-dark/75">
        Each session&apos;s network use and file changes, counted by Guard. Unknown hosts appear as a digest.
      </p>
      {error ? <div role="alert" className="flex flex-wrap items-center gap-3 text-sm text-brand-dark">
        <span>{error}</span>
        <ActionButton variant="outline" onClick={() => setGeneration((value) => value + 1)}>Try again</ActionButton>
      </div> : null}
      <ul className="space-y-2">
        {ordered.slice(0, SHOWN_SESSIONS).map((session, index) => (
          <SessionRow key={`${session.session}:${session.journal ?? ""}:${index}`} session={session} />
        ))}
      </ul>
      {hidden > 0 ? (
        <p className="text-sm text-brand-dark/75">
          {plural(hidden, "earlier session is", "earlier sessions are")} not shown. Run{" "}
          <code className="font-mono text-xs">hol-guard effects summary</code> to see every session.
        </p>
      ) : null}
    </section>
  );
}
