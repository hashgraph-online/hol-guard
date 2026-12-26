import assert from "node:assert/strict";

import { wholeNumber } from "./whole-number";

assert.equal(wholeNumber("7"), 7);
assert.equal(wholeNumber("1e2"), 100);
assert.equal(wholeNumber("2.9"), 2);
for (const text of ["", "e", "1e400"]) assert.equal(wholeNumber(text), 0, text);

console.log("whole-number tests passed");
