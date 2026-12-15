import {
  fetchUndoSessions,
  formatBytes,
  normalizeUndoRestore,
  normalizeUndoSessions,
  pathCountText,
  restoreUndo,
  undoActivityKey,
} from "./undo-journal";

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

const RUN_CALL = "00000000000000000002-abcdef01";
const OLD_CALL = "00000000000000000001-abcdef00";
const RESTORE_CALL = "00000000000000000003-abcdef02";

function listing(): Record<string, unknown> {
  return {
    schema: "guard-undo-cli.v1",
    status: "ok",
    sessions: [
      {
        session: "0123456789abcdef0123456789abcdef",
        calls: [
          { call: OLD_CALL, created_at: 100, origin: "run", paths: 2, bytes: 10 },
          { call: RUN_CALL, created_at: 200, origin: "run", paths: 1, restore_paths: 4, bytes: 2048 },
          { call: "../outside", created_at: 300, origin: "run", paths: 1, bytes: 1 },
          { call: RESTORE_CALL, created_at: 400, origin: "unknown", paths: 1, bytes: 1 },
        ],
      },
      { session: "fedcba9876543210fedcba9876543210", calls: [{ call: RESTORE_CALL, created_at: 500, origin: "restore", paths: 3, bytes: 0 }] },
      { session: "has/slash", calls: [{ call: RUN_CALL, created_at: 900, origin: "run", paths: 1, bytes: 1 }] },
      { session: "0000000000000000000000000000000a", calls: [] },
    ],
  };
}

const sessions = normalizeUndoSessions(listing());
assert(sessions.length === 2, `sessions with a safe id and calls are kept, got ${sessions.length}`);
assert(sessions[0].session === "fedcba9876543210fedcba9876543210", "newest session first");
assert(sessions[0].calls[0].origin === "restore", "restore origin kept");
const calls = sessions[1].calls;
assert(calls.length === 2, "unsafe ids and unknown origins are dropped");
assert(calls[0].call === RUN_CALL && calls[1].call === OLD_CALL, "newest call first");
assert(calls[0].bytes === 2048 && calls[0].paths === 1, "counts kept");
assert(calls[0].restorePaths === 4, "a restore counts the whole group's paths");
assert(calls[1].restorePaths === 2, "a call without a group total restores its own paths");

// The daemon lists oldest first: the limits keep the newest records.
const many = {
  schema: "guard-undo-cli.v1",
  status: "ok",
  sessions: Array.from({ length: 205 }, (_, index) => ({
    session: index.toString(16).padStart(32, "0"),
    calls: Array.from({ length: index === 204 ? 520 : 1 }, (_, call) => ({
      call: `${String(index * 1000 + call).padStart(20, "0")}-abcdef00`,
      created_at: index * 1000 + call,
      origin: "run",
      paths: 1,
      bytes: 1,
    })),
  })),
};
const limited = normalizeUndoSessions(many);
assert(limited.length === 200, `at most 200 sessions, got ${limited.length}`);
assert(limited[0].session === (204).toString(16).padStart(32, "0"), "the newest session survives the limit");
assert(limited[199].session === (5).toString(16).padStart(32, "0"), "the oldest sessions are the ones dropped");
assert(limited[0].calls.length === 500 && limited[0].calls[0].createdAtUnix === 204 * 1000 + 519, "the newest calls survive the limit");

// Calls within one second: the id breaks the tie, so the limit keeps the newer one.
const tied = normalizeUndoSessions({
  schema: "guard-undo-cli.v1",
  status: "ok",
  sessions: [
    {
      session: "0123456789abcdef0123456789abcdef",
      calls: Array.from({ length: 501 }, (_, index) => ({
        call: `${String(index).padStart(20, "0")}-abcdef00`,
        created_at: index < 2 ? 7 : 7 + index,
        origin: index === 0 ? "run" : "restore",
        paths: 4,
        bytes: 9,
      })),
    },
  ],
});
assert(tied[0].calls.length === 500, "the call list is capped");
assert(tied[0].calls[499].call === `${"1".padStart(20, "0")}-abcdef00`, "the newer call of a tied second survives");
assert(tied[0].runPaths === 4 && tied[0].runBytes === 9, "the session total still counts the run the cap dropped");
assert(tied[0].callCount === 501 && tied[0].startedAtUnix === 7, "the session totals cover every call");

// The daemon's own totals cover calls it did not list.
const totals = normalizeUndoSessions({
  schema: "guard-undo-cli.v1",
  status: "ok",
  sessions: [
    {
      session: "0123456789abcdef0123456789abcdef",
      started_at: 3,
      call_count: 80,
      run_paths: 12,
      run_bytes: 400,
      calls: [{ call: RESTORE_CALL, created_at: 500, origin: "restore", paths: 3, bytes: 0 }],
    },
  ],
});
assert(totals[0].runPaths === 12 && totals[0].callCount === 80 && totals[0].startedAtUnix === 3, "daemon totals kept");

assert(undoActivityKey(undefined) === null, "no activity, no key");
assert(
  undoActivityKey({ activity_id: "a1", proof_level: "pre_hook" }) !== undoActivityKey({ activity_id: "a1", proof_level: "post_hook" }),
  "the post-run proof reloads the panel",
);

for (const bad of [
  { ...listing(), schema: "other.v1" },
  { ...listing(), status: "error" },
  { schema: "guard-undo-cli.v1", status: "ok" },
  { schema: "guard-undo-cli.v1", status: "ok", sessions: [{ session: "a1", calls: [{ call: RUN_CALL, created_at: -1, origin: "run", paths: 1, bytes: 1 }] }] },
]) {
  let rejected = false;
  try {
    normalizeUndoSessions(bad);
  } catch {
    rejected = true;
  }
  assert(rejected, `rejected ${JSON.stringify(bad).slice(0, 60)}`);
}

const restored = normalizeUndoRestore({ schema: "guard-undo-cli.v1", status: "ok", restored: 3, skipped: 1, undo: RESTORE_CALL });
assert(restored.restored === 3 && restored.skipped === 1 && restored.undo === RESTORE_CALL, "restore counts");
assert(normalizeUndoRestore({ schema: "guard-undo-cli.v1", status: "ok", restored: 0, skipped: 0, undo: null }).undo === null, "no undo record");

assert(pathCountText(1) === "1 file" && pathCountText(2) === "2 files", "path count text");
assert(formatBytes(512) === "512 B" && formatBytes(2048) === "2.0 KB" && formatBytes(3 * 1024 * 1024) === "3.0 MB", "byte text");

const requests: { path: string; init?: RequestInit }[] = [];
const transport = async (input: RequestInfo, init?: RequestInit) => {
  requests.push({ path: String(input), init });
  const body =
    String(input) === "/v1/undo"
      ? listing()
      : { schema: "guard-undo-cli.v1", status: "ok", restored: 1, skipped: 0, undo: RESTORE_CALL };
  return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
};

const fetched = await fetchUndoSessions(undefined, transport);
assert(fetched.length === 2 && requests[0].path === "/v1/undo", "list request");

await restoreUndo({ kind: "call", id: RUN_CALL }, transport);
assert(requests[1].path === "/v1/undo/restore" && requests[1].init?.method === "POST", "restore request");
assert(requests[1].init?.body === JSON.stringify({ call: RUN_CALL }), "a call restore names only the call");
await restoreUndo({ kind: "session", id: "fedcba9876543210fedcba9876543210" }, transport);
assert(requests[2].init?.body === JSON.stringify({ session: "fedcba9876543210fedcba9876543210" }), "a session restore names only the session");

let refused = false;
try {
  await restoreUndo({ kind: "call", id: "../outside" }, transport);
} catch {
  refused = true;
}
assert(refused && requests.length === 3, "an unsafe id never reaches the daemon");

const failing = async () => new Response(JSON.stringify({ schema: "guard-undo-cli.v1", status: "error", code: "undo_journal_unavailable" }), { status: 503 });
let failed = false;
try {
  await fetchUndoSessions(undefined, failing);
} catch {
  failed = true;
}
assert(failed, "an unavailable journal surfaces as an error");

console.log("undo journal tests passed");
