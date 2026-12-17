import assert from "node:assert/strict";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { BrowserSiteLine, cutHostLeft } from "./browser-site-line";

const prefix = "abcdefghijklmnopqrstuvwxyz.long";
const host = prefix + ".unrelated.example";

assert.equal(cutHostLeft(host, null), host);
assert.equal(cutHostLeft(host, "lated.example"), host);
assert.equal(cutHostLeft(host, "other.example"), host);
assert.equal(cutHostLeft(prefix + ".EXAMPLE.TEST", "example.test"), "….long.EXAMPLE.TEST");
assert.equal(cutHostLeft("short.example", "short.example"), "short.example");

const longName = `${"a".repeat(60)}.example.test`;
const warning = renderToStaticMarkup(createElement(BrowserSiteLine, {
  site: {
    origin: "https://shop.example.test",
    first_visit_in_task: false,
    left_granted_site: false,
    looks_like: longName,
  },
}));
assert.ok(warning.includes(longName), "preserve the full warning label");
assert.ok(warning.includes("overflow-wrap:anywhere"), "let long warning text wrap");
