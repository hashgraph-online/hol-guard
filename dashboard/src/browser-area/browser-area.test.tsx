import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { fetchBrowserProtectionApi } from "../guard-api";
import {
  applyBrowserChange,
  BrowserProtectionApiError,
  normalizeDrivers,
  normalizeExpiredAsks,
  normalizeGrants,
  normalizePromptCounts,
  normalizeSessions,
  normalizeSites,
} from "./browser-area-api";
import { AskAgainStatus, ExpiredAsksSection, type AskAgainState } from "./browser-area-asks";
import { BrowserHero, DensityControl } from "./browser-area-chrome";
import { GrantsSection, SessionsSection } from "./browser-area-live-sections";
import {
  BROWSER_SETTINGS_HREF,
  browserHeroSummary,
  isBrowserAreaPath,
  previewQuestion,
  remainingLabel,
  siteSections,
  targetLabel,
} from "./browser-area-model";
import { SitesSection } from "./browser-area-site-sections";
import { BrowserDriversView } from "../settings/browser-settings";
import { ProviderListView } from "../integrations/integrations-workspace";

const DIGEST = "a".repeat(64);
const sessions = normalizeSessions({
  sessions: [
    {
      session_digest: "s1",
      harness: "codex",
      driver_identity_hash: DIGEST,
      profile_mode: "shared",
      shared_profile: true,
      current_origin: "https://shop.example.test",
      debugging_ports: [9222, "x"],
      first_seen_unix: 1_700_000_000,
      last_seen_unix: 1_700_000_060,
    },
    {
      session_digest: "s2",
      harness: "claude-code",
      profile_mode: "isolated",
      current_origin: "https://docs.example.test",
      first_seen_unix: 1_700_000_000,
      last_seen_unix: 1_700_000_000,
    },
    { session_digest: "broken" },
  ],
});
const grants = normalizeGrants({
  grants: [
    { decision_id: 7, harness: "codex", target: "site", site: "https://docs.example.test", remaining_seconds: 3720 },
    { decision_id: "8", harness: "codex", target: "site" },
  ],
});
const sites = normalizeSites({
  sites: [
    { decision_id: 1, harness: "*", target: "site-verb", decision: "allow", site: "https://docs.example.test", verb: "navigate" },
    { decision_id: 2, harness: "*", target: "site", decision: "allow", site: "https://bank.example.test" },
    { decision_id: 3, harness: "*", target: "deny-site", decision: "block", site: "https://bank.example.test" },
    { decision_id: 4, harness: "*", target: "site", decision: "maybe", site: "https://x.example.test" },
  ],
});
const drivers = normalizeDrivers({
  drivers: [
    { id: "browser.example", name: "Example Driver", publisher_name: "Example", publisher_verified: true, trust_class: "first-party", profile_mode_default: "isolated", tool_count: 1, profile_digest: DIGEST },
    { name: "missing id" },
  ],
});

// Malformed rows are dropped one by one; a missing list is an invalid answer.
assert.equal(sessions.length, 2);
assert.deepEqual(sessions[0].debuggingPorts, [9222]);
assert.equal(sessions[1].sharedProfile, false);
assert.equal(grants.length, 1);
assert.equal(sites.length, 3);
assert.equal(drivers.length, 1);
assert.throws(() => normalizeSessions({}), (error: unknown) => error instanceof BrowserProtectionApiError && error.code === "browser_answer_invalid");

// A block wins: a blocked site never shows as allowed, and session origins with no choice ask.
const sections = siteSections({ sites, sessions, grants });
assert.deepEqual(sections.blocked.map((entry) => entry.site), ["https://bank.example.test"]);
assert.deepEqual(sections.allowed.map((entry) => entry.site), ["https://docs.example.test"]);
assert.deepEqual(sections.ask, ["https://shop.example.test"]);

// An origin under a live grant or a blocked site group does not ask.
const shopGrant = normalizeGrants({
  grants: [{ decision_id: 9, harness: "codex", target: "session-site", site: "https://shop.example.test", remaining_seconds: 600 }],
});
assert.deepEqual(siteSections({ sites, sessions, grants: shopGrant }).ask, []);
const groupBlock = normalizeSites({
  sites: [{ decision_id: 5, harness: "*", target: "deny-site-group", decision: "block", site_group: "example.test" }],
});
const grouped = siteSections({ sites: groupBlock, sessions, grants: [] });
assert.deepEqual(grouped.ask, []);
assert.deepEqual(grouped.blocked.map((entry) => entry.site), ["example.test"]);
const otherGroup = normalizeSites({
  sites: [{ decision_id: 6, harness: "*", target: "deny-site-group", decision: "block", site_group: "ample.test" }],
});
assert.deepEqual(siteSections({ sites: otherGroup, sessions, grants: [] }).ask, ["https://docs.example.test", "https://shop.example.test"]);

// Remembered rows for a site no session has open have no name, but the page still counts them.
const unnamed = normalizeSites({
  sites: [
    { decision_id: 7, harness: "*", target: "site", decision: "allow" },
    { decision_id: 8, harness: "*", target: "site", decision: "allow" },
    { decision_id: 10, harness: "*", target: "deny-site", decision: "block" },
  ],
});
const hidden = siteSections({ sites: unnamed, sessions: [], grants: [] });
assert.deepEqual([hidden.allowed, hidden.blocked, hidden.hiddenAllowed, hidden.hiddenBlocked], [[], [], 2, 1]);
assert.equal(sections.hiddenAllowed + sections.hiddenBlocked, 0);
const hiddenMarkup = renderToStaticMarkup(createElement(SitesSection, { sections: hidden, density: "simple", busy: false, onChange: () => undefined }));
assert.match(hiddenMarkup, /2 remembered allows are for a site no session has open/);
assert.match(hiddenMarkup, /1 remembered block is for a site no session has open/);
assert.doesNotMatch(hiddenMarkup, /No site has a remembered allow|No site is blocked/);

// Plain labels.
assert.equal(remainingLabel(null), "Until you remove it");
assert.equal(remainingLabel(30), "Less than a minute left");
assert.equal(remainingLabel(3720), "1 h 2 min left");
assert.equal(targetLabel("site-verb"), "One action on one site");
assert.equal(targetLabel("future-target"), "future-target");
assert.match(previewQuestion({ kind: "forget", subject: "https://bank.example.test", settled: false, rowCount: 2, challenge: "c", body: {} }), /2 remembered choices/);

// Routes.
assert.equal(isBrowserAreaPath("/extensions/browser"), true);
assert.equal(isBrowserAreaPath("/extensions/browser/"), true);
for (const other of ["/extensions", "/extensions/browser/x", "/extensions/browsers", "/extensions/integrations"]) {
  assert.equal(isBrowserAreaPath(other), false, other);
}

// The fetch allowlist refuses any path outside the browser routes before a request is made.
for (const path of ["/v1/browser/sessions?x=1", "/v1/browser/../settings", "/v1/browser/grants/revoke/apply", "/v1/browser/sites/allow", "/v1/browser/asks/again/preview", "/v1/browser/asks"]) {
  await assert.rejects(fetchBrowserProtectionApi(path), /Invalid browser protection API path/, path);
}

// A settled preview or one without a proof never posts.
await assert.rejects(
  applyBrowserChange({ kind: "block", subject: "s", settled: true, rowCount: 1, challenge: "c", body: { site: "s" } }),
  (error: unknown) => error instanceof BrowserProtectionApiError && error.code === "browser_nothing_to_change",
);
await assert.rejects(
  applyBrowserChange({ kind: "revoke", subject: "s", settled: false, rowCount: 1, challenge: null, body: { decision_id: 7 } }),
  (error: unknown) => error instanceof BrowserProtectionApiError && error.code === "browser_nothing_to_change",
);

// Density changes only what is shown.
const noop = () => undefined;
const simple = renderToStaticMarkup(createElement(SessionsSection, { sessions, density: "simple" }));
const developer = renderToStaticMarkup(createElement(SessionsSection, { sessions, density: "developer" }));
assert.match(simple, /Your everyday profile/);
assert.doesNotMatch(simple, /Debugging ports/);
assert.doesNotMatch(simple, new RegExp(DIGEST));
assert.match(developer, /9222/);
assert.match(developer, new RegExp(DIGEST));
// Every row offers its action, and every action button meets the touch target.
const sitesMarkup = renderToStaticMarkup(createElement(SitesSection, { sections, density: "simple", busy: false, onChange: () => undefined }));
assert.match(sitesMarkup, /aria-label="Forget https:\/\/bank\.example\.test"/);
assert.match(sitesMarkup, /aria-label="Block https:\/\/shop\.example\.test"/);
assert.match(sitesMarkup, /aria-label="Forget https:\/\/docs\.example\.test"/);
const grantsMarkup = renderToStaticMarkup(createElement(GrantsSection, { grants, density: "simple", busy: true, onChange: noop }));
assert.match(grantsMarkup, /1 h 2 min left/);
assert.match(grantsMarkup, /disabled=""/);
for (const markup of [sitesMarkup, grantsMarkup]) {
  for (const button of markup.match(/<button[^>]*>/g) ?? []) assert.match(button, /min-h-11/, button);
}

// BP-T171: a site that asks shows how often Guard asked, and the covering grant only as advice.
assert.deepEqual(normalizePromptCounts({ sites: [] }), [], "an older Core without counts lists none");
const promptCounts = normalizePromptCounts({
  sites: [],
  prompt_counts: [
    { site: "https://shop.example.test", raised: 4, allowed: 4, denied: 0, suggest_site_grant: true },
    { site: "https://docs.example.test", raised: 0, allowed: 0, denied: 0, suggest_site_grant: true },
    { raised: 2 },
  ],
});
assert.equal(promptCounts.length, 1, "a row with no ask or no site is dropped");
const countedMarkup = renderToStaticMarkup(
  createElement(SitesSection, { sections, promptCounts, density: "simple", busy: false, onChange: () => undefined }),
);
assert.match(countedMarkup, /data-prompt-count="4"/);
assert.match(countedMarkup, /Guard asked 4 times on this site\. You allowed 4 and denied 0\./);
assert.match(countedMarkup, /data-site-grant-suggestion/);
assert.equal(
  (countedMarkup.match(/<button[^>]*>/g) ?? []).length,
  (sitesMarkup.match(/<button[^>]*>/g) ?? []).length,
  "the suggestion adds no button that could file a grant",
);
const unsuggested = normalizePromptCounts({
  prompt_counts: [{ site: "https://shop.example.test", raised: 1, allowed: 0, denied: 1, suggest_site_grant: false }],
});
const unsuggestedMarkup = renderToStaticMarkup(
  createElement(SitesSection, { sections, promptCounts: unsuggested, density: "simple", busy: false, onChange: () => undefined }),
);
assert.match(unsuggestedMarkup, /Guard asked once on this site/);
assert.doesNotMatch(unsuggestedMarkup, /data-site-grant-suggestion/);
assert.doesNotMatch(unsuggestedMarkup, /expired with no answer/);

// BPN-T031: an expired card is counted under its site and listed with one Ask again.
const expiredCount = normalizePromptCounts({
  prompt_counts: [{ site: "https://shop.example.test", raised: 3, allowed: 1, denied: 0, expired: 2 }],
});
assert.equal(expiredCount[0]?.expired, 2);
assert.match(
  renderToStaticMarkup(createElement(SitesSection, { sections, promptCounts: expiredCount, density: "simple", busy: false, onChange: noop })),
  /You allowed 1 and denied 0\. 2 cards expired with no answer\./,
);
assert.deepEqual(normalizeExpiredAsks(null), [], "a Core without the route lists nothing");
const expiredAsks = normalizeExpiredAsks({
  asks: [
    { request_id: "req-1", harness: "claude-code", intent: "browser.navigation", site: "https://shop.example.test", expired_at: "2026-12-14T09:00:00+00:00", can_ask_again: true },
    { request_id: "req-2", harness: "codex", intent: "browser.transfer", site: null, expired_at: null, can_ask_again: false },
    { harness: "codex", intent: "browser.inspect" },
  ],
});
assert.equal(expiredAsks.length, 2, "a row with no request id is dropped");
const idleAsks: AskAgainState = { busy: null, error: null, asked: new Set(), announcement: "", askAgain: async () => undefined };
assert.equal(renderToStaticMarkup(createElement(ExpiredAsksSection, { asks: [], density: "simple", state: idleAsks })), "");
const asksMarkup = renderToStaticMarkup(createElement(ExpiredAsksSection, { asks: expiredAsks, density: "simple", state: idleAsks }));
assert.match(asksMarkup, /Expired asks/);
assert.match(asksMarkup, /Open a page/);
assert.match(asksMarkup, /aria-label="Ask again: Open a page on https:\/\/shop\.example\.test"/);
assert.match(asksMarkup, /Already asked again/);
assert.equal((asksMarkup.match(/<button[^>]*>/g) ?? []).length, 1, "a card asked again once offers no second ask");
assert.doesNotMatch(asksMarkup, /Allow/, "the list never allows anything");
assert.doesNotMatch(asksMarkup, /req-1/, "request ids stay in Developer details");
assert.match(renderToStaticMarkup(createElement(ExpiredAsksSection, { asks: expiredAsks, density: "developer", state: idleAsks })), /req-1/);
const failedMarkup = renderToStaticMarkup(
  createElement(ExpiredAsksSection, { asks: expiredAsks, density: "simple", state: { ...idleAsks, error: "browser_ask_already_asked_again" } }),
);
assert.match(failedMarkup, /role="alert"[^>]*>Guard already asked again once\./);
const busyMarkup = renderToStaticMarkup(createElement(ExpiredAsksSection, { asks: expiredAsks, density: "simple", state: { ...idleAsks, busy: "req-1" } }));
assert.match(busyMarkup, /disabled=""/);
assert.match(busyMarkup, /Asking…/);
const askedMarkup = renderToStaticMarkup(
  createElement(ExpiredAsksSection, { asks: expiredAsks, density: "simple", state: { ...idleAsks, asked: new Set(["req-1"]) } }),
);
assert.match(askedMarkup, /Back in your approval queue/, "a card asked again shows as done while the list reloads");
assert.equal((askedMarkup.match(/<button[^>]*>/g) ?? []).length, 0, "a card asked again offers no second click");
const reExpiredMarkup = renderToStaticMarkup(
  createElement(ExpiredAsksSection, { asks: expiredAsks, density: "simple", state: { ...idleAsks, asked: new Set(["req-1", "req-2"]) } }),
);
assert.equal((reExpiredMarkup.match(/Back in your approval queue/g) ?? []).length, 1, "a card the reload reports as asked again is not shown as back in the queue");
assert.match(reExpiredMarkup, /Already asked again/, "a card that expired again after asking again shows as already asked");
assert.match(
  renderToStaticMarkup(createElement(AskAgainStatus, { announcement: "" })),
  /role="status" aria-live="polite"[^>]*><\/p>/,
  "the status region is mounted before there is anything to announce",
);
assert.match(
  renderToStaticMarkup(createElement(AskAgainStatus, { announcement: "Open a page is back in your approval queue." })),
  />Open a page is back in your approval queue\.<\/p>/,
);
const loadFailedMarkup = renderToStaticMarkup(
  createElement(ExpiredAsksSection, { asks: [], density: "simple", state: idleAsks, loadError: "browser_store_unavailable", onRetry: noop }),
);
assert.match(loadFailedMarkup, /role="alert"/, "a failed read is shown, not hidden as an empty list");
assert.match(loadFailedMarkup, />Retry</);

// Setup moved to Settings > Browser: providers and driver profiles render there, never on this page.
assert.equal(BROWSER_SETTINGS_HREF, "/settings?section=browser");
const driverMarkup = renderToStaticMarkup(createElement(BrowserDriversView, { drivers }));
assert.match(driverMarkup, /Example Driver/);
assert.match(driverMarkup, /Verified publisher: Example/);
assert.match(driverMarkup, /first-party/);
assert.match(driverMarkup, new RegExp(DIGEST), "profile details stay reachable behind the disclosure");
assert.match(renderToStaticMarkup(createElement(BrowserDriversView, { drivers: [] })), /No driver profile is installed/);
const providerMarkup = renderToStaticMarkup(
  createElement(ProviderListView, {
    providers: [
      { id: "provider.exampleshield", name: "ExampleShield", summary: "", verified: false, fixture: false, state: "connected", capabilities: [] },
      { id: "provider.other", name: "Other", summary: "", verified: false, fixture: false, state: "not_connected", capabilities: [] },
    ],
  }),
);
assert.match(providerMarkup, /href="\/extensions\/provider\.exampleshield"/);
assert.match(providerMarkup, /Connected/);
assert.match(providerMarkup, /Not connected/);

// The hero names the exposure first: a shared or unknown profile is in reach, separate profiles are not.
const exposed = browserHeroSummary({ sites, sessions, grants });
assert.equal(exposed.tone, "review");
assert.equal(exposed.badge, "Everyday profile in reach");
assert.deepEqual(exposed.facts, ["2 live sessions", "1 live grant", "1 site allowed", "1 site blocked"]);
const apart = browserHeroSummary({ sites: [], sessions: sessions.filter((session) => !session.sharedProfile), grants: [] });
assert.equal(apart.tone, "clear");
assert.equal(apart.badge, "Separate profiles");
// Unknown is possible access, never confirmed access; hidden remembered rows still count in the facts.
const unknownOnly = browserHeroSummary({
  sites: [],
  sessions: [{ ...sessions[1], profileMode: "unknown", sharedProfile: false }],
  grants: [],
});
assert.equal(unknownOnly.badge, "Profile not known");
assert.match(unknownOnly.detail, /^If it is your everyday profile/);
assert.match(
  renderToStaticMarkup(createElement(SessionsSection, { sessions: [{ ...sessions[1], profileMode: "unknown", sharedProfile: false }], density: "simple" })),
  /text-brand-attention-text/,
);
assert.deepEqual(browserHeroSummary({ sites: unnamed, sessions: [], grants: [] }).facts.slice(2), [
  "0 sites allowed",
  "0 sites blocked",
  "3 choices for unopened sites",
]);
const idle = browserHeroSummary({ sites: [], sessions: [], grants: [] });
assert.equal(idle.badge, "Ready");
const heroMarkup = renderToStaticMarkup(createElement(BrowserHero, { summary: exposed }));
assert.match(heroMarkup, /data-testid="browser-area-hero"/);
assert.match(heroMarkup, /An agent can reach your signed-in sites\./);

// Density is one radio group; the picked level is the checked one.
const density = renderToStaticMarkup(createElement(DensityControl, { density: "advanced", onSelect: noop }));
assert.equal(density.match(/type="radio"/g)?.length, 3);
assert.match(density, /checked="" value="advanced"/);

console.log("browser-area tests passed");
