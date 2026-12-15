import { useCallback, useEffect, useState } from "react";

import { ActionButton } from "../approval-center-primitives";
import { useConfirmDialog } from "../confirm-dialog";
import { fetchUndoJournalApi } from "../guard-api";
import {
  fetchUndoSessions,
  formatBytes,
  pathCountText,
  restoreUndo,
  type UndoCall,
  type UndoRestoreResult,
  type UndoSession,
  type UndoTarget,
} from "./undo-journal";

type LoadState =
  | { kind: "loading"; previous: UndoSession[] | null }
  | { kind: "ready"; sessions: UndoSession[] }
  | { kind: "error"; previous: UndoSession[] | null };

type RestoreState =
  | { kind: "idle" }
  | { kind: "running"; target: UndoTarget }
  | { kind: "done"; result: UndoRestoreResult }
  | { kind: "failed" };

const SHOWN_SESSIONS = 5;

function timeText(unix: number): string {
  return new Date(unix * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

function sessionTotals(session: UndoSession): { paths: number; bytes: number } {
  return session.calls
    .filter((call) => call.origin === "run")
    .reduce((total, call) => ({ paths: total.paths + call.paths, bytes: total.bytes + call.bytes }), { paths: 0, bytes: 0 });
}

function restoreSummary(result: UndoRestoreResult): string {
  const restored = `Restored ${pathCountText(result.restored)}.`;
  const skipped = result.skipped > 0 ? ` ${pathCountText(result.skipped)} could not be restored safely and were left as they are.` : "";
  const undo = result.undo ? " The restore is listed below, so you can undo it too." : "";
  return restored + skipped + undo;
}

function CallRow(props: { call: UndoCall; busy: boolean; onRestore: (call: UndoCall) => void }) {
  const { call } = props;
  return (
    <li className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-50 py-2 last:border-0">
      <div className="min-w-0">
        <p className="text-sm font-medium text-brand-dark">{call.origin === "run" ? "Sandboxed command" : "Restore"}</p>
        <p className="text-xs tabular-nums text-slate-500">
          {timeText(call.createdAtUnix)} · {pathCountText(call.paths)} · {formatBytes(call.bytes)} kept
        </p>
      </div>
      <ActionButton variant="outline" disabled={props.busy} onClick={() => props.onRestore(call)}>
        {call.origin === "run" ? "Restore" : "Undo restore"}
      </ActionButton>
    </li>
  );
}

/**
 * What the undo journal kept from sandboxed commands, and restoring it
 * (GSB-T134). Counts only: the journal never sends a path or contents here.
 * It reloads whenever `activityKey` (the newest command activity) changes,
 * and on Refresh.
 */
export function UndoJournalPanel(props: { activityKey?: string | null }) {
  const [state, setState] = useState<LoadState>({ kind: "loading", previous: null });
  const [restore, setRestore] = useState<RestoreState>({ kind: "idle" });
  const [showAll, setShowAll] = useState(false);
  const [generation, setGeneration] = useState(0);
  const { confirm, dialog } = useConfirmDialog();

  useEffect(() => {
    const controller = new AbortController();
    setState((current) => ({ kind: "loading", previous: current.kind === "ready" ? current.sessions : current.previous }));
    fetchUndoSessions(controller.signal, fetchUndoJournalApi).then(
      (sessions) => setState({ kind: "ready", sessions }),
      () => {
        if (controller.signal.aborted) return;
        setState((current) => ({ kind: "error", previous: current.kind === "ready" ? current.sessions : current.previous }));
      },
    );
    return () => controller.abort();
  }, [generation, props.activityKey]);

  const reload = useCallback(() => setGeneration((value) => value + 1), []);

  const run = useCallback(
    async (target: UndoTarget, title: string, description: string) => {
      const confirmed = await confirm({ title, description, confirmLabel: "Restore" });
      if (!confirmed) return;
      setRestore({ kind: "running", target });
      try {
        setRestore({ kind: "done", result: await restoreUndo(target, fetchUndoJournalApi) });
      } catch {
        setRestore({ kind: "failed" });
      }
      setGeneration((value) => value + 1);
    },
    [confirm],
  );

  const restoreCall = (call: UndoCall) =>
    void run(
      { kind: "call", id: call.call },
      call.origin === "run" ? "Restore what this command changed?" : "Undo this restore?",
      `Guard puts back ${pathCountText(call.paths)} as they were before. It keeps what it replaces first, so you can undo this too.`,
    );
  const restoreSession = (session: UndoSession) =>
    void run(
      { kind: "session", id: session.session },
      "Restore everything this session changed?",
      "Guard puts back every file the session's sandboxed commands changed, as it was before the first change. It keeps what it replaces first, so you can undo this too.",
    );

  const sessions = state.kind === "ready" ? state.sessions : state.previous;
  const shown = sessions && !showAll ? sessions.slice(0, SHOWN_SESSIONS) : sessions;
  const busy = restore.kind === "running";

  return (
    <section className="min-w-0 space-y-4 rounded-lg border border-slate-200 bg-white p-4" aria-labelledby="undo-journal-title">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="undo-journal-title" className="font-mono text-[11px] font-semibold uppercase tracking-[0.22em] text-brand-blue">
            Undo
          </h2>
          <p className="mt-1 text-xs text-slate-500">
            Guard keeps the earlier state of everything a sandboxed command changes in your workspace, for 14 days.
          </p>
        </div>
        <ActionButton variant="outline" disabled={state.kind === "loading" || busy} onClick={reload}>
          Refresh
        </ActionButton>
      </div>
      {sessions === null && state.kind === "loading" ? <div className="guard-skeleton h-20 w-full" aria-label="Loading the undo journal" /> : null}
      {state.kind === "error" ? (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900" role="status">
          <p>{sessions ? "Refresh failed. Showing the last loaded journal." : "The undo journal is unavailable."}</p>
          <ActionButton variant="outline" onClick={reload}>
            Try again
          </ActionButton>
        </div>
      ) : null}
      <div aria-live="polite">
        {restore.kind === "done" ? (
          <p className="rounded-lg border border-slate-200 bg-slate-50 px-4 py-3 text-sm text-slate-700" role="status">
            {restoreSummary(restore.result)}
          </p>
        ) : null}
        {restore.kind === "failed" ? (
          <p className="rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900" role="status">
            The restore did not finish. The list below shows what the journal still holds.
          </p>
        ) : null}
      </div>
      {sessions && sessions.length === 0 ? <p className="text-sm text-slate-600">No sandboxed command has changed your workspace yet.</p> : null}
      {shown && shown.length > 0 ? (
        <ul className="space-y-3">
          {shown.map((session) => {
            const totals = sessionTotals(session);
            return (
              <li key={session.session} className="rounded-lg border border-slate-100 p-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <p className="text-xs text-slate-500">
                    Session started {timeText(session.calls[session.calls.length - 1].createdAtUnix)} · {pathCountText(totals.paths)} changed
                  </p>
                  {totals.paths > 0 ? (
                    <ActionButton variant="outline" disabled={busy} onClick={() => restoreSession(session)}>
                      Restore session
                    </ActionButton>
                  ) : null}
                </div>
                <ul className="mt-2">
                  {session.calls.map((call) => (
                    <CallRow key={call.call} call={call} busy={busy} onRestore={restoreCall} />
                  ))}
                </ul>
              </li>
            );
          })}
        </ul>
      ) : null}
      {sessions && sessions.length > SHOWN_SESSIONS ? (
        <ActionButton variant="outline" onClick={() => setShowAll((value) => !value)}>
          {showAll ? "Show recent sessions" : `Show all ${sessions.length} sessions`}
        </ActionButton>
      ) : null}
      {dialog}
    </section>
  );
}
