import assert from "node:assert/strict";

import { createPageRead, PAGE_READ_LIMIT_MS, type PageAnswer } from "./page-read";

type Pending = { resolve: (value: string) => void; reject: (error: Error) => void };

function harness() {
  const reads: Pending[] = [];
  const shown: PageAnswer<string>[] = [];
  let clock = 0;
  const page = createPageRead<string>(
    () => new Promise((resolve, reject) => reads.push({ resolve, reject })),
    (answer) => shown.push(answer),
    () => clock,
  );
  return { page, reads, shown, advance: (ms: number) => { clock += ms; } };
}

{
  const { page, reads, shown, advance } = harness();
  const first = page.again();
  advance(PAGE_READ_LIMIT_MS - 1);
  assert.equal(page.again(), first, "a retry joins a read that is still under way");
  assert.equal(reads.length, 1);
  let settled = false;
  void first.then(() => { settled = true; });
  await Promise.resolve();
  assert.equal(settled, false, "a retry is not over before its read has an answer");
  reads[0].resolve("slow");
  await first;
  assert.deepEqual(shown, [{ value: "slow" }]);
}

{
  const { page, reads, shown, advance } = harness();
  const hung = page.again();
  advance(PAGE_READ_LIMIT_MS);
  const second = page.again();
  assert.equal(reads.length, 2, "a hung read does not hold up later retries");
  reads[0].resolve("late");
  await hung;
  assert.deepEqual(shown, [{ value: "late" }], "a late answer still counts while nothing newer has answered");
  reads[1].resolve("newer");
  await second;
  assert.deepEqual(shown.at(-1), { value: "newer" });
}

{
  const { page, reads, shown, advance } = harness();
  const old = page.again();
  advance(PAGE_READ_LIMIT_MS);
  const newer = page.again();
  reads[0].reject(new Error("old failure"));
  await old;
  assert.deepEqual(shown, [], "an old failure does not speak for the read still under way");
  reads[1].resolve("newer");
  await newer;
  assert.deepEqual(shown, [{ value: "newer" }]);
}

{
  const { page, reads, shown } = harness();
  const before = page.again();
  const after = page.fresh();
  assert.equal(reads.length, 2, "a change is followed by a read that began after it");
  reads[0].resolve("before the change");
  await before;
  assert.deepEqual(shown, []);
  reads[1].resolve("after the change");
  await after;
  assert.deepEqual(shown, [{ value: "after the change" }]);
}

{
  const { page, reads, shown } = harness();
  const open = page.again();
  page.close();
  reads[0].resolve("for a page that is gone");
  await open;
  assert.deepEqual(shown, []);
}

console.log("page-read.test.ts: all assertions passed");
