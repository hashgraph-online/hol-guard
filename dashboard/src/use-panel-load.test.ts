import assert from "node:assert/strict";
import { createAnswerOrder } from "./use-automatic-retry";
import { createReturnCounter } from "./use-guard-returns";
import { failureReason, keepLoading } from "./use-panel-load";

const settle = () => new Promise<void>((resolve) => setImmediate(resolve));

async function main() {
  const waits: number[] = [];
  let next = () => {};
  let cancelled = 0;
  const wait = (task: () => void, ms: number) => {
    waits.push(ms);
    next = task;
    return () => { cancelled += 1; };
  };
  const signals: AbortSignal[] = [];
  const loaded: string[] = [];
  const failing: Array<string | null> = [];
  let answer: () => Promise<string> = () => Promise.reject(new TypeError("Failed to fetch"));
  const options = {
    load: (signal: AbortSignal) => { signals.push(signal); return answer(); },
    onLoaded: (value: string) => loaded.push(value),
    onFailing: (value: string | null) => failing.push(value),
    everyMs: 5_000,
    wait,
  };

  const stop = keepLoading(options);
  await settle();
  next();
  await settle();
  assert.deepEqual(failing, [], "a short outage is not shown at all");
  next();
  await settle();
  assert.deepEqual(failing, ["Guard did not answer."], "a lasting failure is named once it is clear it lasts");
  assert.deepEqual(waits, [2_000, 4_000, 8_000], "every failure is followed by another try");

  answer = () => Promise.resolve("back");
  next();
  await settle();
  assert.deepEqual(loaded, ["back"], "the panel loads by itself once Guard answers");
  assert.deepEqual(failing, ["Guard did not answer.", null], "the message goes away without a click");
  assert.equal(waits.at(-1), 5_000, "reading goes on at the normal pace");

  stop();
  assert.equal(cancelled, 1, "leaving the page cancels the next read");
  next();
  await settle();
  assert.deepEqual(loaded, ["back"], "an answer after leaving the page is dropped");

  assert.deepEqual(signals.slice(0, 3).map((signal) => signal.aborted), [true, true, true], "a failed read is closed before the next one");
  let release = (_value: string) => {};
  answer = () => new Promise((resolve) => { release = resolve; });
  const leave = keepLoading(options);
  assert.equal(signals.at(-1)?.aborted, false);
  leave();
  assert.equal(signals.at(-1)?.aborted, true, "leaving the page cancels a read that has not answered");
  release("late");
  await settle();
  assert.deepEqual(loaded, ["back"], "its late answer is dropped");
  answer = () => Promise.resolve("back");
  assert.equal(failureReason(new Error("Request failed with 401")), "Request failed with 401");

  const once: number[] = [];
  keepLoading({ ...options, everyMs: undefined, wait: (_task, ms) => { once.push(ms); return () => {}; } });
  await settle();
  assert.deepEqual(once, [], "a panel without a pace reads once when that worked");

  const order = createAnswerOrder();
  const shown: string[] = [];
  const troubles: Array<string | null> = [];
  let resolveRead = (_value: string) => {};
  let rejectRead = (_error: Error) => {};
  const shared = keepLoading({
    load: () => new Promise<string>((resolve, reject) => { resolveRead = resolve; rejectRead = reject; }),
    onLoaded: (value) => shown.push(value),
    onFailing: (reason) => troubles.push(reason),
    order,
    wait,
  });
  order.begin()();
  resolveRead("a rule that was just removed");
  await settle();
  assert.deepEqual(shown, [], "an older read does not replace a newer list");
  for (let tries = 0; tries < 2; tries += 1) {
    next();
    rejectRead(new Error("slow"));
    await settle();
  }
  next();
  order.begin()();
  rejectRead(new Error("slow"));
  await settle();
  assert.deepEqual(troubles, [], "an older failure does not replace a newer list");
  next();
  resolveRead("current");
  await settle();
  assert.deepEqual(shown, ["current"], "the list is read again after a dropped answer");
  shared();

  const count = createReturnCounter();
  assert.equal(count("loading"), 0);
  assert.equal(count("ready"), 0, "the first load is not a return");
  assert.equal(count("error"), 0);
  assert.equal(count("error"), 0);
  assert.equal(count("ready"), 1, "coming back is counted once");
  assert.equal(count("ready"), 1);
  console.log("panel load tests passed");
}

void main();
