import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { fetchProviderIntegrationApi } from "../guard-api";
import { followExtensionsLink, parseIntegrationsRoute } from "./integrations-route";
import { ProviderDetailView, ProviderListView } from "./integrations-workspace";
import {
  normalizeProviderDetail,
  normalizeProviderList,
  quietProviderReason,
  safeHttpsUrl,
  undoProviderQuiet,
} from "./provider-integrations-api";

const SHIELD = "provider.exampleshield";
const summary = {
  id: SHIELD,
  name: "ExampleShield",
  summary: "Fixture origin reputation",
  verified: false,
  state: "not_connected",
  capabilities: ["browser.origin-reputation"],
};
const rawDetail = {
  summary,
  publisher_name: "Example Publisher",
  publisher_url: "https://publisher.example",
  surfaces: ["browser"],
  hosts: ["api.exampleshield.example"],
  privacy_url: "https://publisher.example/privacy",
  terms_url: "javascript:alert(1)",
  obtain_url: null,
  auth_kind: "api-key",
  shares: ["target.origin", "target.path_prefix"],
  enabled_opt_in_facts: ["target.path_prefix"],
  settings: [
    { capability: "browser.origin-reputation", effect: "tighten", require_fresh_check: false, quieted_reason_codes: [] },
  ],
  last_verified_at_ms: null,
  cache_counts: {},
};

// Routes: only the two Integrations shapes are claimed; every other Extensions path is left alone.
assert.deepEqual(parseIntegrationsRoute("/extensions/integrations"), { kind: "integrations" });
assert.deepEqual(parseIntegrationsRoute("/extensions/integrations/"), { kind: "integrations" });
assert.deepEqual(parseIntegrationsRoute(`/extensions/${SHIELD}`), { kind: "provider", providerId: SHIELD });
for (const other of ["/extensions", "/extensions/command.git", "/extensions/provider.", "/extensions/provider.-x",
  "/extensions/provider.a/b", "/extensions/provider.%E0%A4%A", "/extensions/add"]) {
  assert.equal(parseIntegrationsRoute(other), null, other);
}

// A modified or non-primary click keeps the browser's default (new tab, new window).
for (const modifier of [{ metaKey: true }, { ctrlKey: true }, { shiftKey: true }, { altKey: true }, { button: 1 }]) {
  let prevented = false;
  followExtensionsLink(
    { button: 0, metaKey: false, ctrlKey: false, shiftKey: false, altKey: false, ...modifier, preventDefault: () => { prevented = true; } },
    "/extensions/integrations",
  );
  assert.equal(prevented, false, JSON.stringify(modifier));
}

// The fetch allowlist refuses any path outside the provider routes before a request is made.
for (const path of ["/v1/integrations/providers/../settings", "/v1/integrations/providers/provider.x/other",
  "/v1/integrations/providers/command.git", "/v1/integrations/providers?x=1"]) {
  await assert.rejects(fetchProviderIntegrationApi(path), /Invalid provider integration API path/, path);
}

// Normalizers refuse a malformed answer instead of rendering it.
assert.equal(normalizeProviderList({ providers: [summary] })[0].name, "ExampleShield");
assert.throws(() => normalizeProviderList({ providers: [{ ...summary, state: "online" }] }));
assert.throws(() => normalizeProviderList({ providers: [{ ...summary, id: "command.git" }] }));
const detail = normalizeProviderDetail(rawDetail);
assert.equal(detail.publisherUrl, "https://publisher.example/");
assert.equal(safeHttpsUrl("http://publisher.example"), null);
assert.equal(safeHttpsUrl("https://user:pw@publisher.example"), null);

const list = renderToStaticMarkup(createElement(ProviderListView, { providers: normalizeProviderList({ providers: [summary] }) }));
assert.doesNotMatch(list, /<h1/, "the list is a section of Settings > Browser, not a page");
assert.match(list, /href="\/extensions\/provider\.exampleshield"/);
assert.match(list, /Site reputation/);
assert.match(list, /Not connected/);
assert.match(renderToStaticMarkup(createElement(ProviderListView, { providers: [] })), /No provider integrations ship/);

const page = renderToStaticMarkup(createElement(ProviderDetailView, { detail, onConnect: () => undefined }));
// The provider page uses the full-width, left-aligned container the other Extensions pages use.
const pageRootClass = /^<div class="([^"]*)"/.exec(page)?.[1] ?? "";
assert.match(pageRootClass, /\bw-full\b/);
assert.doesNotMatch(pageRootClass, /max-w-|mx-auto/);
assert.match(page, /What it checks/);
assert.match(page, /known for phishing, malware or scams/);
assert.match(page, /What leaves this device/);
assert.match(page, /The website&#x27;s address without a path/);
assert.match(page, /The first part of the page path \(you turned this on\)/);
assert.equal(page.match(/The first part of the page path/g)?.length, 1, "a declared opt-in fact is listed once");
assert.doesNotMatch(page, /keys stay here/, "the key goes to the provider, so the page never says it stays");
const notEnabled = renderToStaticMarkup(createElement(ProviderDetailView, {
  detail: normalizeProviderDetail({ ...rawDetail, enabled_opt_in_facts: [] }),
  onConnect: () => undefined,
}));
assert.match(notEnabled, /The first part of the page path \(only if you turn it on\)/);
assert.match(page, /api\.exampleshield\.example/);
assert.match(page, /HOL has not verified this publisher/);
assert.match(page, /href="https:\/\/publisher\.example\/privacy"[^>]*rel="noopener noreferrer"/);
assert.doesNotMatch(page, /javascript:/, "a non-https terms link is never rendered");
assert.match(page, />Connect</);

const connected = normalizeProviderDetail({ ...rawDetail, summary: { ...summary, state: "connected", verified: true } });
const connectedPage = renderToStaticMarkup(createElement(ProviderDetailView, { detail: connected, onConnect: () => undefined }));
assert.match(connectedPage, /Verified publisher: Example Publisher/);
assert.match(connectedPage, /Ask before risky actions/);
assert.match(connectedPage, />Replace key</);

// The loopback test provider is marked on the list and the page; a shipped provider never is.
const fixtureSummary = { ...summary, id: "provider.fixture-shield", fixture: true };
assert.equal(normalizeProviderList({ providers: [summary] })[0].fixture, false, "a missing mark reads as not a fixture");
assert.throws(() => normalizeProviderList({ providers: [{ ...summary, fixture: "yes" }] }));
const markedList = renderToStaticMarkup(createElement(ProviderListView, {
  providers: normalizeProviderList({ providers: [summary, fixtureSummary] }),
}));
assert.equal(markedList.match(/Test fixture/g)?.length, 1, "only the fixture row is marked");
assert.doesNotMatch(list, /Test fixture/);
assert.doesNotMatch(page, /Test fixture/);
const fixturePage = renderToStaticMarkup(createElement(ProviderDetailView, {
  detail: normalizeProviderDetail({ ...rawDetail, summary: fixtureSummary }),
  onConnect: () => undefined,
}));
assert.match(fixturePage, /Test fixture/);

// The noise view: a connected provider shows its week; an answer without `noise` reads as an empty week.
assert.deepEqual(detail.noise, {
  windowDays: 7, reviews: 0, allowedThrough: 0, blocks: 0, wouldHaveReviewed: 0, quietedReasonCodes: [],
});
assert.doesNotMatch(page, /Reviews it caused/, "a provider that is not connected shows no noise view");
assert.match(connectedPage, /Last 7 days/);
assert.match(connectedPage, /This provider has not changed any decision/);
const noisy = normalizeProviderDetail({
  ...rawDetail,
  summary: { ...summary, state: "connected" },
  noise: {
    window_days: 7, reviews: 3, allowed_through: 2, blocks: 1, would_have_reviewed: 4,
    quieted_reason_codes: { phishing: 1, new_domain: 5, bogus: -2 },
  },
});
assert.deepEqual(noisy.noise.quietedReasonCodes, [{ code: "new_domain", count: 5 }, { code: "phishing", count: 1 }]);
const noisyPage = renderToStaticMarkup(createElement(ProviderDetailView, { detail: noisy, onConnect: () => undefined }));
assert.match(noisyPage, /Reviews it caused<\/dt><dd[^>]*>3</);
assert.match(noisyPage, /Of those, you allowed<\/dt><dd[^>]*>2</);
assert.match(noisyPage, /Blocks<\/dt><dd[^>]*>1</);
assert.match(noisyPage, /Reviews held back by Observe<\/dt><dd[^>]*>4</);
assert.match(noisyPage, /new_domain<\/span> · 5 times/);
assert.match(noisyPage, /phishing<\/span> · 1 time</);
assert.doesNotMatch(noisyPage, /bogus/, "a malformed count is dropped, not shown");

// The trial (BPN-T100): counts show only while a check records findings; an older answer has none.
assert.deepEqual(detail.comparisons, []);
assert.doesNotMatch(connectedPage, /provider-trial/);
const trial = (compared: number) => renderToStaticMarkup(createElement(ProviderDetailView, {
  detail: normalizeProviderDetail({
    ...rawDetail,
    summary: { ...summary, state: "connected" },
    comparisons: [{
      capability: "browser.origin-reputation", compared, agreed: compared, provider_only: 0, guard_only: 0, needed: 20,
    }],
  }),
  onConnect: () => undefined,
}));
assert.match(trial(7), /7 of 20 answers compared/);
assert.match(trial(7), /Agreed with Guard<\/dt><dd[^>]*>7</);
assert.match(trial(20), /20 answers compared\. The trial is complete\./);
assert.doesNotMatch(trial(0), /Agreed with Guard/, "no counts before the first answer");

// Quieted reasons (BP-T177): listed once each with Undo; nothing shows when none is quieted.
assert.deepEqual(detail.quietedReasons, []);
assert.doesNotMatch(connectedPage, /Reasons you stopped being asked about/);
const quieted = normalizeProviderDetail({
  ...rawDetail,
  summary: { ...summary, state: "connected" },
  settings: [
    { capability: "browser.origin-reputation", effect: "tighten", require_fresh_check: false,
      quieted_reason_codes: ["phishing", "new_domain", "Bad Code", 7] },
    { capability: "browser.download-reputation", effect: "observe", require_fresh_check: false,
      quieted_reason_codes: ["phishing"] },
  ],
});
assert.deepEqual(quieted.quietedReasons, ["new_domain", "phishing"], "deduplicated, sorted, malformed codes dropped");
const quietedPage = renderToStaticMarkup(createElement(ProviderDetailView, { detail: quieted, onConnect: () => undefined }));
assert.match(quietedPage, /Reasons you stopped being asked about/);
assert.match(quietedPage, /Guard still records these from ExampleShield as findings/);
assert.equal(quietedPage.match(/>Undo</g)?.length, 2);
assert.match(quietedPage, /aria-label="Ask again about new_domain"/);
assert.doesNotMatch(quietedPage, /Bad Code/);
await assert.rejects(undoProviderQuiet(SHIELD, "Bad Code"), /invalid_request/, "a malformed code never leaves the page");
await assert.rejects(undoProviderQuiet("command.git", "phishing"), /provider_not_found/);
// Quieting is reachable only from the card's offer, through the preview's one-use proof.
await assert.rejects(quietProviderReason(SHIELD, "Bad Code"), /invalid_request/);
await assert.rejects(quietProviderReason("command.git", "phishing"), /provider_not_found/);
await assert.rejects(
  fetchProviderIntegrationApi(`/v1/integrations/providers/${SHIELD}/quiet/apply`),
  /Invalid provider integration API path/,
);

console.log("integrations tests passed");
