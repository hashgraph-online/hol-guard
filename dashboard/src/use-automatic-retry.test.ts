import assert from "node:assert/strict";

import { retryDelaySeconds, waitAfterTry } from "./use-automatic-retry";

assert.equal(waitAfterTry(1, 20), retryDelaySeconds(1), "a refused connection keeps the usual wait");
assert.equal(waitAfterTry(9, 10_000), 2, "a request that hung for ten seconds is not followed by ten more");
assert.equal(waitAfterTry(9, 60_000), 2, "a short pause always remains between tries");

console.log("use-automatic-retry.test.ts: all assertions passed");
