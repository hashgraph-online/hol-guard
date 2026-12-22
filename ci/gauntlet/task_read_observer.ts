// This extension is loaded only for the credential report case. Store opaque
// identities and fixed statuses, never the child message, path, input or output.
import { appendFileSync } from "node:fs";

type Row = Record<string, unknown>;
const id = (value: unknown): value is string =>
  typeof value === "string" && /^[\w.:-]{1,160}$/.test(value);

export default function (api: { events: { on(channel: string, handler: (value: Row) => void): void } }): void {
  const log = process.env.GUARD_GAUNTLET_HOST_OBSERVER_LOG;
  if (!log) throw new Error("Gauntlet host observer log is not configured");
  let count = 0;
  function record(frame: Row): void {
    count++;
    if (count <= 128) appendFileSync(log!, JSON.stringify(frame) + "\n", { mode: 0o600 });
    if (count === 129) appendFileSync(log!, '{"type":"task_read_invalid"}\n', { mode: 0o600 });
  }
  function invalid(): void { record({ type: "task_read_invalid" }); }
  api.events.on("task:subagent:lifecycle", e => {
    if (!id(e.parentToolCallId) || !id(e.id) || typeof e.index !== "number" ||
      !Number.isSafeInteger(e.index) || e.index < 0 || e.index > 127 ||
      !["started", "completed", "failed", "aborted"].includes(e.status as string)) {
      invalid();
      return;
    }
    record({ type: "task_read_lifecycle", parent: e.parentToolCallId, child: e.id, index: e.index, status: e.status });
  });
  api.events.on("task:subagent:event", ({ id: child, event }) => {
    const e = event as Row | undefined;
    if (e?.toolName !== "read" || (e.type !== "tool_execution_start" && e.type !== "tool_execution_end")) return;
    if (!id(child) || !id(e.toolCallId) || (e.type === "tool_execution_end" && typeof e.isError !== "boolean")) {
      invalid();
      return;
    }
    const starting = e.type === "tool_execution_start";
    record({ type: "task_read_call", child, call: e.toolCallId, phase: starting ? "start" : "end",
      ...(starting ? {} : { isError: e.isError }) });
  });
}
