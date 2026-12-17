import assert from "node:assert/strict";

import { cutHostLeft } from "./browser-site-line";

const prefix = "abcdefghijklmnopqrstuvwxyz.long";
const host = prefix + ".unrelated.example";

assert.equal(cutHostLeft(host, null), host);
assert.equal(cutHostLeft(host, "lated.example"), host);
assert.equal(cutHostLeft(host, "other.example"), host);
assert.equal(cutHostLeft(prefix + ".EXAMPLE.TEST", "example.test"), "….long.EXAMPLE.TEST");
assert.equal(cutHostLeft("short.example", "short.example"), "short.example");
