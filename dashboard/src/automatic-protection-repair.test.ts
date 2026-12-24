import assert from "node:assert/strict";

import {
  AUTOMATIC_REPAIR_INTERVAL_MS,
  automaticRepairDue,
  recordAutomaticRepair,
  repairProofRejected,
  repairUntilSettled,
} from "./automatic-protection-repair";
import { GuardRepairRequestError } from "./guard-repair-api";
import { ProtectionRepairFlowError, RECHECK_UNAVAILABLE_SIGNATURE } from "./protection-repair-flow";
import { retryDelaySeconds } from "./use-automatic-retry";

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

function run(options: {
  protection: Array<string | Error>;
  full?: Error;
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
      return answer ?? "done";
    },
    runFullRepair: async () => {
      calls.push("full");
      if (options.full) throw options.full;
    },
  });
  return { calls, done };
}

const left = new Error("left something behind");

const quick = run({ protection: ["fixed"] });
assert.equal(await quick.done, "fixed");
assert.deepEqual(quick.calls, ["protection"], "a quick repair that works is the only one");

const escalated = run({ protection: [left, "fixed"] });
assert.equal(await escalated.done, "fixed");
assert.deepEqual(escalated.calls, ["protection", "full", "protection"]);

const refused = run({ protection: [left], full: new Error("full repair refused") });
await assert.rejects(refused.done, left, "a full repair that cannot run never hides the first result");

const gated = run({ protection: [left], mayRunFullRepair: false });
await assert.rejects(gated.done, left);
assert.deepEqual(gated.calls, ["protection"], "the full repair never runs around an approval gate");

const proven = run({ protection: ["fixed"], credentials: { approval_password: "synthetic" } });
assert.equal(await proven.done, "fixed");
assert.deepEqual(proven.calls, ["full", "protection"]);

const recheck = new ProtectionRepairFlowError("recheck unavailable", [], RECHECK_UNAVAILABLE_SIGNATURE);
const unavailable = run({ protection: [recheck] });
await assert.rejects(unavailable.done, recheck);
assert.deepEqual(unavailable.calls, ["protection"], "a failed recheck does not start a second repair");

assert.deepEqual([0, 1, 2, 3, 4, 5, 99].map(retryDelaySeconds), [2, 4, 8, 15, 30, 30, 30]);

console.log("automatic-protection-repair.test.ts: all assertions passed");
