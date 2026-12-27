import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { normalizeHolds } from "./browser-area-holds";
import { HoldsSection } from "./browser-area-holds-section";

const why = "This would send text from a page on https://crm.example.test to https://paste.example.test.";
const holds = normalizeHolds({
  holds: [
    { request_id: "req-1", harness: "codex", intent: "browser.navigation", why, held_at: "2026-12-14T08:00:00Z", outcome: "held", report: null },
    { request_id: "req-2", harness: "claude-code", intent: null, why, held_at: null, outcome: "allowed", report: { expect: "allow" } },
    { request_id: "req-3", harness: "cursor", intent: "browser.privileged", why, outcome: "expired" },
    { harness: "codex", why },
  ],
});
assert.equal(holds.length, 3, "a row with no request id is dropped");
assert.deepEqual(normalizeHolds(null), []);
assert.deepEqual(normalizeHolds({ holds: "no" }), []);

const render = (props: Partial<Parameters<typeof HoldsSection>[0]>) =>
  renderToStaticMarkup(createElement(HoldsSection, { holds, density: "simple", loadError: null, onRetry: () => {}, ...props }));

const markup = render({});
assert.match(markup, /Held by Guard/);
assert.match(markup, /Open a page/);
assert.match(markup, /Search or open a web page/);
assert.equal(markup.split(why).length - 1 >= 3, true, "each row says what goes from where to where");
// One click opens the review, the next allows it once or always.
assert.equal(markup.match(/href="\/requests\//g)?.length, 1, "only a step still held can be allowed");
assert.match(markup, /href="\/requests\/req-1"/);
assert.equal(markup.match(/>This was wrong</g)?.length, 2, "a reported step has no second button");
assert.match(markup, /Report saved on this device/);
assert.doesNotMatch(markup, /req-1</);
assert.match(render({ density: "developer" }), /<dd[^>]*>req-1<\/dd>/);

assert.equal(render({ holds: [] }), "", "nothing held shows nothing");
const failed = render({ holds: [], loadError: "browser_store_unavailable" });
assert.match(failed, /role="alert"/);
assert.match(failed, /Retry/);
