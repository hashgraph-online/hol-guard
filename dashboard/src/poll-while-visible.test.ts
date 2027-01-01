import assert from "node:assert/strict";

import { pollWhileVisible } from "./poll-while-visible";

let tick: (() => void) | undefined;
let listener: (() => void) | undefined;
const page = {
  hidden: false,
  addEventListener: (name: string, run: () => void) => {
    assert.equal(name, "visibilitychange");
    listener = run;
  },
  removeEventListener: (_name: string, run: () => void) => {
    if (listener === run) listener = undefined;
  },
};
Object.assign(globalThis, {
  document: page,
  window: {
    setInterval: (run: () => void, ms: number) => {
      assert.equal(ms, 12_000);
      tick = run;
      return 7;
    },
    clearInterval: (id: number) => {
      assert.equal(id, 7);
      tick = undefined;
    },
  },
});

let loads = 0;
const stop = pollWhileVisible(() => { loads += 1; }, 12_000);
assert.equal(loads, 1, "a page loads once when it opens");
tick?.();
assert.equal(loads, 2, "a visible page keeps asking");

page.hidden = true;
listener?.();
for (let round = 0; round < 5; round += 1) tick?.();
assert.equal(loads, 2, "a hidden page asks Guard for nothing");

page.hidden = false;
listener?.();
assert.equal(loads, 3, "a page loads again as soon as it is shown");
tick?.();
assert.equal(loads, 4, "and then keeps asking");

stop();
assert.equal(tick, undefined, "the timer stops with the page");
assert.equal(listener, undefined, "the listener stops with the page");

page.hidden = true;
loads = 0;
const stopHidden = pollWhileVisible(() => { loads += 1; }, 12_000);
assert.equal(loads, 1, "a page opened in the background still loads once");
stopHidden();
