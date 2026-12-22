import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { ContextAssistanceApiError } from "./api";
import { codexLeanCaption, CodexLeanSessions } from "./codex-lean";
import { readCodexLean, setCodexLean } from "./codex-lean-api";

const originalWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
const originalFetch = globalThis.fetch;
const storage = new Map<string, string>();
const browserStorage = { getItem: (key: string) => storage.get(key) ?? null, setItem: (key: string, value: string) => { storage.set(key, value); } };
Object.defineProperty(globalThis, "window", { configurable: true, value: {
  location: new URL("http://127.0.0.1:4781/guard/cigar?guard-token=lean-test-session"),
  sessionStorage: browserStorage, localStorage: browserStorage,
} });
const calls: Array<{ url: string; init?: RequestInit }> = [];
let payload: unknown = { schema: "guard-codex-lean-sessions.v1", state: "off", limit: null, config_path: "/h/.codex/config.toml" };
let status = 200;
globalThis.fetch = async (input, init) => {
  calls.push({ url: String(input), init });
  return new Response(JSON.stringify(payload), { status, headers: { "Content-Type": "application/json" } });
};
try {
  assert.deepEqual(await readCodexLean(), { state: "off", limit: null });
  assert.equal(calls[0].url, "http://127.0.0.1:4781/v1/context-assistance/codex-lean");
  assert.equal(calls[0].init?.method, "GET");

  assert.deepEqual(await setCodexLean(false, { currentPassword: "pw", totpCode: "123456" }), { state: "off", limit: null });
  assert.deepEqual(JSON.parse(String(calls[1].init?.body)), { enabled: false, approval_password: "pw", approval_totp_code: "123456" },
    "turning it off names no size");
  await setCodexLean(false);
  assert.deepEqual(JSON.parse(String(calls[2].init?.body)), { enabled: false }, "no proof fields are sent without a proof");

  status = 403;
  payload = { error: "approval_gate_proof_required", message: "Approve this change." };
  await assert.rejects(setCodexLean(false), (error: unknown) => error instanceof ContextAssistanceApiError
    && error.code === "approval_gate_proof_required" && error.message === "Guard needs your approval before this change.");
  status = 409;
  payload = { error: "codex_lean_unavailable", code: "codex_config_unreadable" };
  await assert.rejects(setCodexLean(false), /could not read your Codex config/);
  status = 500;
  payload = { error: "internal" };
  await assert.rejects(readCodexLean(), /could not check your Codex config/, "a failed read does not talk about a change");
  await assert.rejects(setCodexLean(false), /could not change your Codex config\. Nothing was changed/);
  status = 200;
  payload = { state: "maybe", limit: null };
  await assert.rejects(readCodexLean(), /does not understand/);

  calls.length = 0;
  payload = { state: "on", limit: 60_000 };
  assert.deepEqual(await setCodexLean(true, { currentPassword: "pw", totpCode: "" }), { state: "on", limit: 60_000 });
  assert.deepEqual(JSON.parse(String(calls[0].init?.body)), { enabled: true, limit: 60_000, approval_password: "pw" },
    "turning it on asks for the tested size and still sends the proof");

  // Both sides of the trade are on the page before the user picks.
  for (const state of [{ state: "off", limit: null }, { state: "on", limit: 60_000 }] as const) {
    const caption = codexLeanCaption(state);
    assert.match(caption, /passes 60,000 tokens/);
    assert.match(caption, /19–54% less/);
    assert.match(caption, /76% of the checks, against 81%/);
  }
  for (const [limit, shown] of [[30_000, /passes 30,000 tokens/], [90_000, /passes 90,000 tokens/]] as const) {
    const caption = codexLeanCaption({ state: "on", limit });
    assert.match(caption, shown, "a size set in the terminal is shown as it is");
    assert.match(caption, /only from that summary/);
    assert.match(caption, /figures are for 60,000 tokens, not this size/);
    assert.doesNotMatch(caption, /%/, "a size Guard did not test promises no savings");
  }
  assert.match(codexLeanCaption({ state: "yours", limit: 200_000 }), /you set, so Guard left it/);

  // Before the config read answers the page cannot tell whose size is there, so it shows nothing.
  const markup = renderToStaticMarkup(<CodexLeanSessions gate={null} disabled={false} />);
  assert.equal(markup, "");
} finally {
  globalThis.fetch = originalFetch;
  if (originalWindow) Object.defineProperty(globalThis, "window", originalWindow);
  else Reflect.deleteProperty(globalThis, "window");
}
