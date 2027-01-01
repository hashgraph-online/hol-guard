import { connectionLostCopy, runtimeErrorKind, sessionLostCopy } from "./home-runtime-error";
import { automaticSignInDue } from "./runtime-error-state";

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(message);
  }
}

assert(runtimeErrorKind("unauthorized (401)") === "session", "a 401 is a lost session, not a stopped Guard");
assert(runtimeErrorKind("Failed to fetch") === "daemon", "an unreachable Guard is a lost connection");

for (const reconnecting of [true, false]) {
  const copy = sessionLostCopy(reconnecting);
  assert(copy.body.includes("still running"), "a lost session says Guard still runs");
  assert(!/not reachable|can't connect/i.test(copy.title + copy.body), "a lost session never claims Guard is down");
}

// Guard only renews a session the window already had, so Reconnect alone can be a dead end.
assert(sessionLostCopy(false).body.includes("hol-guard dashboard"), "a window that cannot sign itself in says how to open a signed one");

const waiting = connectionLostCopy(false);
assert(waiting.body.includes("don't need to do anything"), "the first tries ask nothing of the person");
assert(connectionLostCopy(true).body.includes("restart"), "after several tries the copy names the next step");

assert(automaticSignInDue(1_000, null), "the first lost session signs in by itself");
assert(!automaticSignInDue(60_999, 1_000), "a refused session is not retried in a loop");
assert(automaticSignInDue(61_000, 1_000), "a later lost session signs in by itself again");

console.log("home-runtime-error.test.ts: all assertions passed");
