import assert from "node:assert/strict";

import { focusReturnTarget } from "./use-focus-trap";

const dialog = { contains: (element: string | null) => element === "dialog button" };

assert.equal(
  focusReturnTarget(dialog, "dialog button", "opener"),
  "opener",
  "an auto-focused dialog button is never where focus returns to",
);
assert.equal(
  focusReturnTarget(dialog, "opener", "closed drawer button"),
  "opener",
  "a dialog that replaces another returns to the element the first one handed focus back to",
);
assert.equal(focusReturnTarget(dialog, null, "opener"), null);

console.log("use-focus-trap.test.ts: all assertions passed");
