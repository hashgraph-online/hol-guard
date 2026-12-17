import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { fetchEffectSessions, readEffectSession } from "./effect-sessions-api";
import type { EffectSession } from "./effect-sessions-api";
import { EffectSessionsPanel } from "./effect-sessions-panel";

const storage = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
Object.defineProperty(globalThis, "window", { configurable: true, value: {
  location: { origin: "http://127.0.0.1:4174", pathname: "/", search: "", hash: "" },
  sessionStorage: storage, localStorage: storage,
} });

function present(value: EffectSession | null): EffectSession {
  if (value === null) throw new Error("the session was not read");
  return value;
}

const connected = {
  session: "broker-session-synthetic",
  journal: "c".repeat(64),
  first_ms: 1_700_000_000_000,
  last_ms: 1_700_000_060_000,
  crossings: { tunnel: 3, registry: 2 },
  refusals: { destination_not_allowed: 1 },
  effects: { held: 1 },
  hosts: { "registry.example.test": 2, "git.example.test": 2, "docs.example.test": 1, ["d".repeat(16)]: 0 },
  sent: 2048,
  received: 3 * 1024 * 1024,
  changes: {
    calls: 2,
    paths: { workspace: { created: 3, replaced: 1 }, repository_metadata: { created: 0, replaced: 2 } },
    created: 3,
    replaced: 3,
    unsettled: 1,
    listed: [],
    unlisted: 0,
  },
};
const offline = { session: "", journal: "e".repeat(64), changes: { calls: 1, paths: { workspace: { created: 1, replaced: 0 } } } };

const session = present(readEffectSession(connected));
assert.equal(session.sent, 2048);
assert.deepEqual(session.changes?.paths.workspace, { created: 3, replaced: 1 });
assert.equal(readEffectSession({ journal: "x" }), null);
assert.equal(readEffectSession({ session: "s", sent: -4 })?.sent, 0);
const quiet = present(readEffectSession(offline));
assert.equal(quiet.firstMs, null);

const markup = renderToStaticMarkup(<EffectSessionsPanel initial={[quiet, session]} />);
assert.match(markup, /What agent sessions did/);
assert.match(markup, /Reached 4 hosts over 5 connections: git\.example\.test, registry\.example\.test, docs\.example\.test and 1 more\./);
assert.match(markup, /Guard refused 1 connection\./);
assert.match(markup, /Guard held 1 effect for review\./);
assert.match(markup, /Sent 2\.0 KB, received 3\.0 MB\./);
assert.match(markup, /Changed 4 workspace files \(3 new, 1 replaced or removed\); 2 Git metadata files \(0 new, 2 replaced or removed\) in 2 contained calls\./);
assert.match(markup, /1 path was kept before a run/);
assert.match(markup, /Session with no network use/);
assert.match(markup, /Changed 1 workspace files \(1 new, 0 replaced or removed\) in 1 contained call\./);
// Newest first: the connected session ended last.
assert.ok(markup.indexOf("Session started") < markup.indexOf("Session with no network use"));
assert.doesNotMatch(markup, /earlier session/);

const many = Array.from({ length: 7 }, (_, index) => ({ ...session, session: `s${index}`, lastMs: index + 1 }));
assert.match(renderToStaticMarkup(<EffectSessionsPanel initial={many} />), /2 earlier sessions are not shown/);
assert.equal(renderToStaticMarkup(<EffectSessionsPanel load={async () => []} />), "");

const previousFetch = globalThis.fetch;
try {
  let path = "";
  globalThis.fetch = async (input) => {
    path = String(input);
    return new Response(JSON.stringify({ schema: "guard-effects-cli.v1", status: "ok", sessions: [connected, { bad: 1 }] }),
      { status: 200 });
  };
  const loaded = await fetchEffectSessions();
  assert.match(path, /\/v1\/effects\/sessions/);
  assert.equal(loaded.length, 1);
  globalThis.fetch = async () => new Response("", { status: 404 });
  assert.deepEqual(await fetchEffectSessions(), []);
  globalThis.fetch = async () => new Response(JSON.stringify({ message: "private-server-marker" }), { status: 500 });
  await assert.rejects(fetchEffectSessions(), /could not be loaded/);
} finally {
  globalThis.fetch = previousFetch;
}
console.log("effect sessions panel tests passed");
