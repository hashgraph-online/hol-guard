import assert from "node:assert/strict";
import { createReturnCounter } from "./use-guard-returns";
import { keepLoading } from "./use-panel-load";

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
  const loaded: string[] = [];
  const failing: boolean[] = [];
  let answer: () => Promise<string> = () => Promise.reject(new TypeError("Failed to fetch"));
  const options = {
    load: () => answer(),
    onLoaded: (value: string) => loaded.push(value),
    onFailing: (value: boolean) => failing.push(value),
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
  assert.deepEqual(failing, [true], "a lasting failure is named once it is clear it lasts");
  assert.deepEqual(waits, [2_000, 4_000, 8_000], "every failure is followed by another try");

  answer = () => Promise.resolve("back");
  next();
  await settle();
  assert.deepEqual(loaded, ["back"], "the panel loads by itself once Guard answers");
  assert.deepEqual(failing, [true, false], "the message goes away without a click");
  assert.equal(waits.at(-1), 5_000, "reading goes on at the normal pace");

  stop();
  assert.equal(cancelled, 1, "leaving the page cancels the next read");
  next();
  await settle();
  assert.deepEqual(loaded, ["back"], "an answer after leaving the page is dropped");

  const once: number[] = [];
  keepLoading({ ...options, everyMs: undefined, wait: (_task, ms) => { once.push(ms); return () => {}; } });
  await settle();
  assert.deepEqual(once, [], "a panel without a pace reads once when that worked");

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
