import assert from "node:assert/strict";

import {
  AUTOMATIC_REPAIR_INTERVAL_MS,
  automaticRepairAllowed,
  automaticRepairDue,
  claimAutomaticRepair,
  fullRepairLeftovers,
  recordAutomaticRepair,
  repairProofRejected,
  repairUntilSettled,
} from "./automatic-protection-repair";
import { GuardRepairRequestError, normalizeRepairReport } from "./guard-repair-api";
import { ProtectionRepairFlowError, RECHECK_UNAVAILABLE_SIGNATURE, type ProtectionRepairResult } from "./protection-repair-flow";
import { createAnswerOrder, retryDelaySeconds, withDeadline } from "./use-automatic-retry";

function memoryStorage(initial?: string) {
  const values = new Map<string, string>(initial === undefined ? [] : [["hol-guard.automatic-repair", initial]]);
  return {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => void values.set(key, value),
  };
}

// One problem is repaired by itself at most once per interval, on every page.
const storage = memoryStorage();
assert.equal(automaticRepairDue("a:fail:x", 1_000, storage), true);
recordAutomaticRepair("a:fail:x", 1_000, storage);
assert.equal(automaticRepairDue("a:fail:x", 1_000 + AUTOMATIC_REPAIR_INTERVAL_MS - 1, storage), false);
assert.equal(automaticRepairDue("a:fail:x", 1_000 + AUTOMATIC_REPAIR_INTERVAL_MS, storage), true);
assert.equal(automaticRepairDue("b:fail:y", 1_000, storage), true, "another problem is repaired on its own");
assert.equal(automaticRepairDue("", 1_000, storage), false, "nothing to repair");
const otherPage = memoryStorage(JSON.stringify({ "c:fail:z": 5_000 }));
assert.equal(automaticRepairDue("c:fail:z", 6_000, otherPage), false, "a repair started on another page counts");
assert.equal(automaticRepairDue("d:fail:w", 6_000, memoryStorage("not json")), true, "damaged storage is ignored");
recordAutomaticRepair("e:fail:v", 6_000, null);
assert.equal(automaticRepairDue("e:fail:v", 7_000, null), false, "a page without storage still remembers");

assert.equal(repairProofRejected(new GuardRepairRequestError(403, null, "wrong")), true);
assert.equal(repairProofRejected(new GuardRepairRequestError(503, null, "down")), false);
assert.equal(repairProofRejected(new Error("wrong")), false);

// Pages share one claim. The second page waits for the lock and then finds it taken.
const lockNames: string[] = [];
const locks = {
  request: async (name: string, callback: () => boolean) => {
    lockNames.push(name);
    return callback();
  },
};
const shared = memoryStorage();
assert.equal(await claimAutomaticRepair("f:fail:u", shared, locks), true);
assert.equal(await claimAutomaticRepair("f:fail:u", shared, locks), false, "one problem is claimed once");
assert.equal(lockNames.length, 2, "checking and recording happen inside the lock");
assert.equal(await claimAutomaticRepair("g:fail:t", shared, null), true, "a browser without locks still repairs");
assert.equal(await claimAutomaticRepair("h:fail:s", null, null), false, "a claim no other page can see is not taken");
const fullStorage = { ...memoryStorage(), setItem: () => { throw new Error("full"); } };
assert.equal(await claimAutomaticRepair("i:fail:r", fullStorage, locks), false, "nor is one that could not be saved");
assert.equal(await claimAutomaticRepair("i:fail:r", shared, locks), true, "a refused claim does not use up the interval");

assert.equal(await withDeadline(Promise.resolve("ok"), 5), "ok");
await assert.rejects(withDeadline(new Promise(() => undefined), 5), /did not answer in time/);

// Guard never repairs by itself past an approval gate, or when it cannot tell.
assert.equal(await automaticRepairAllowed(async () => null), false, "an unreported gate is not an open one");
assert.equal(await automaticRepairAllowed(async () => ({ enabled: false })), true);
assert.equal(await automaticRepairAllowed(async () => ({ enabled: true })), false);
assert.equal(await automaticRepairAllowed(async () => Promise.reject(new Error("down"))), false);

function report(steps: Array<Record<string, unknown>>) {
  return normalizeRepairReport({ schema: "guard.repair.v1", dry_run: false, status: "repaired", summary: "x", steps });
}

const healthyReport = report([{ step: "hooks", title: "App hooks", status: "ok", summary: "Healthy." }]);
assert.equal(fullRepairLeftovers(healthyReport), "");

function run(options: {
  protection: Array<string | Error | ProtectionRepairResult>;
  full?: Error | ReturnType<typeof report>;
  mayRunFullRepair?: boolean;
  credentials?: { approval_password: string };
}) {
  const calls: string[] = [];
  const answers = [...options.protection];
  const done = repairUntilSettled({
    mayRunFullRepair: options.mayRunFullRepair ?? true,
    credentials: options.credentials as never,
    repairProtection: async () => {
      calls.push("protection");
      const answer = answers.shift();
      if (answer instanceof Error) throw answer;
      if (typeof answer === "object") return answer;
      return { message: answer ?? "done", unfinished: false };
    },
    runFullRepair: async () => {
      calls.push("full");
      if (options.full instanceof Error) throw options.full;
      return options.full ?? healthyReport;
    },
  });
  return { calls, done };
}

const left = new Error("left something behind");

const quick = run({ protection: ["fixed"] });
assert.equal((await quick.done).message, "fixed");
assert.deepEqual(quick.calls, ["protection"], "a quick repair that works is the only one");

const escalated = run({ protection: [left, "fixed"] });
assert.equal((await escalated.done).message, "fixed");
assert.deepEqual(escalated.calls, ["protection", "full", "protection"]);

const refused = run({ protection: [left], full: new Error("full repair refused") });
await assert.rejects(refused.done, left, "a full repair that cannot run never hides the first result");

await assert.rejects(repairUntilSettled({
  mayRunFullRepair: true,
  stepLimitMs: 5,
  repairProtection: async () => { throw left; },
  runFullRepair: () => new Promise(() => undefined),
}), left, "a full repair that never answers still ends, so the page offers its next step");
let fullRepairsStarted = 0;
await assert.rejects(repairUntilSettled({
  mayRunFullRepair: true,
  stepLimitMs: 5,
  repairProtection: () => new Promise(() => undefined),
  runFullRepair: async () => {
    fullRepairsStarted += 1;
    return healthyReport;
  },
}), /did not answer in time/);
assert.equal(fullRepairsStarted, 0, "a quick repair that may still be running never overlaps with a full one");

const gated = run({ protection: [left], mayRunFullRepair: false });
await assert.rejects(gated.done, left);
assert.deepEqual(gated.calls, ["protection"], "the full repair never runs around an approval gate");

const proven = run({ protection: ["fixed"], credentials: { approval_password: "synthetic" } });
assert.equal((await proven.done).message, "fixed");
assert.deepEqual(proven.calls, ["full", "protection"]);

const partly: ProtectionRepairResult = { message: "partly fixed", unfinished: true };
const unfinished = run({ protection: [partly, "fixed"] });
assert.equal((await unfinished.done).message, "fixed");
assert.deepEqual(unfinished.calls, ["protection", "full", "protection"], "work left over goes on to the full repair");

const unfinishedGated = run({ protection: [partly], mayRunFullRepair: false });
assert.equal((await unfinishedGated.done).message, "partly fixed");
assert.deepEqual(unfinishedGated.calls, ["protection"]);

const unfinishedRefused = run({ protection: [partly], full: new Error("full repair refused") });
assert.equal((await unfinishedRefused.done).message, "partly fixed");

const leftover = run({
  protection: [left, "fixed"],
  full: report([
    { step: "hooks", title: "App hooks", status: "error", summary: "No." },
    { step: "leaks", title: "Leftover folders", status: "changed", summary: "More.", budget_exhausted: true },
  ]),
});
assert.match((await leftover.done).message, /^fixed Not finished: App hooks, Leftover folders\./, "failed steps are never hidden");
assert.equal((await leftover.done).unfinished, true, "a full repair that left something says so");
assert.equal((await unfinished.done).unfinished, false);
assert.equal((await unfinishedRefused.done).unfinished, true);

const recheck = new ProtectionRepairFlowError("recheck unavailable", [], RECHECK_UNAVAILABLE_SIGNATURE);
const unavailable = run({ protection: [recheck] });
await assert.rejects(unavailable.done, recheck);
assert.deepEqual(unavailable.calls, ["protection"], "a failed recheck does not start a second repair");

const order = createAnswerOrder();
const slow = order.begin();
const fast = order.begin();
assert.equal(fast(), true);
assert.equal(slow(), false, "a slow request never replaces a newer answer");
assert.equal(order.begin()(), true);

assert.deepEqual([0, 1, 2, 3, 4, 5, 99].map(retryDelaySeconds), [2, 4, 8, 10, 10, 10, 10]);

console.log("automatic-protection-repair.test.ts: all assertions passed");
