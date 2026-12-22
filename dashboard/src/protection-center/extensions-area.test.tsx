import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { BrowserAreaWorkspace } from "../browser-area/browser-area-workspace";
import { WorkspacePageHeader } from "../workspace-page-header";
import {
  BROWSER_DRIVER_CONTRIBUTE_HREF,
  COMMAND_EXTENSION_CONTRIBUTE_HREF,
  EXTENSIONS_AREAS,
  ExtensionPromoteActions,
  ExtensionsAreaNav,
} from "./extensions-area";
import { advertiseUrl } from "./extensions-discover-model";

// Each contribution link points at a guide this repository ships, and the guide exists.
for (const [href, file] of [
  [COMMAND_EXTENSION_CONTRIBUTE_HREF, "contributing.md"],
  [BROWSER_DRIVER_CONTRIBUTE_HREF, "browser-driver-contributing.md"],
] as const) {
  assert.ok(href.startsWith("https://"), `${file} link is absolute`);
  assert.ok(href.endsWith(`/docs/guard/extensions/${file}`), `${file} link names the shipped guide`);
  assert.doesNotThrow(
    () => readFileSync(new URL(`../../../docs/guard/extensions/${file}`, import.meta.url)),
    `docs/guard/extensions/${file} exists`,
  );
}
assert.notEqual(COMMAND_EXTENSION_CONTRIBUTE_HREF, BROWSER_DRIVER_CONTRIBUTE_HREF);

// Both areas share one set of links with distinct ids and distinct destinations.
assert.deepEqual(EXTENSIONS_AREAS.map((area) => area.value), ["extensions", "browser"]);
assert.equal(new Set(EXTENSIONS_AREAS.map((area) => area.id)).size, EXTENSIONS_AREAS.length);
assert.deepEqual(EXTENSIONS_AREAS.map((area) => area.href), ["/extensions", "/extensions/browser"]);

/** The hrefs of every anchor in the markup, in order, keyed by test id. */
function actionHrefs(markup: string): Record<string, string> {
  const result: Record<string, string> = {};
  for (const match of markup.matchAll(/<a [^>]*>/g)) {
    const testId = /data-testid="([^"]+)"/.exec(match[0])?.[1];
    const href = /href="([^"]+)"/.exec(match[0])?.[1];
    if (testId && href) result[testId] = href.replaceAll("&amp;", "&");
  }
  return result;
}

// One component renders contribute and sponsor for either area; sponsoring is the same flow.
for (const [href, label] of [
  [COMMAND_EXTENSION_CONTRIBUTE_HREF, "Contribute an extension"],
  [BROWSER_DRIVER_CONTRIBUTE_HREF, "Contribute a driver profile"],
] as const) {
  const markup = renderToStaticMarkup(createElement(ExtensionPromoteActions, { contributeHref: href, contributeLabel: label }));
  const hrefs = actionHrefs(markup);
  assert.equal(hrefs["contribute-extension-action"], href);
  assert.equal(hrefs["sponsor-extension-action"], advertiseUrl("extensions_header"));
  assert.match(markup, new RegExp(label));
  assert.match(markup, /Sponsor an extension/);
  assert.equal((markup.match(/rel="noopener noreferrer"/g) ?? []).length, 2);
  assert.equal((markup.match(/referrerPolicy="no-referrer"|referrerpolicy="no-referrer"/gi) ?? []).length, 2);
  assert.equal((markup.match(/target="_blank"/g) ?? []).length, 2);
}
// The sponsor link is the one header placement of the existing sponsor flow.
const sponsor = new URL(advertiseUrl("extensions_header"));
assert.equal(sponsor.protocol, "https:");
assert.equal(sponsor.searchParams.get("placement"), "extensions_header");
assert.equal(sponsor.searchParams.get("intent"), "extension-promotion");
assert.equal(sponsor.searchParams.get("source"), "guard_local");

// The Browser page uses the shared full-width container, the shared header tabs, and the shared actions.
const browserPage = renderToStaticMarkup(createElement(BrowserAreaWorkspace));
const rootClass = /<div class="([^"]*)" data-testid="browser-area-workspace"/.exec(browserPage)?.[1] ?? "";
assert.match(rootClass, /\bw-full\b/);
assert.doesNotMatch(rootClass, /max-w-|mx-auto/);
assert.match(browserPage, /<h1[^>]*>Browser<\/h1>/);
assert.match(browserPage, /<nav[^>]*aria-label="Extensions areas"/);
assert.doesNotMatch(browserPage, /role="tab(list)?"/);
assert.match(browserPage, /<a[^>]*id="extensions-area-link-browser"[^>]*aria-current="page"|<a[^>]*aria-current="page"[^>]*id="extensions-area-link-browser"/);
assert.doesNotMatch(browserPage, /<a[^>]*id="extensions-area-link-extensions"[^>]*aria-current/);
assert.match(browserPage, /<a[^>]*id="extensions-area-link-extensions"[^>]*href="\/extensions"|<a[^>]*href="\/extensions"[^>]*id="extensions-area-link-extensions"/);
const browserHrefs = actionHrefs(browserPage);
assert.equal(browserHrefs["contribute-extension-action"], BROWSER_DRIVER_CONTRIBUTE_HREF);
assert.equal(browserHrefs["sponsor-extension-action"], advertiseUrl("extensions_header"));
assert.equal(browserHrefs["browser-settings-action"], "/settings?section=browser");
// The shared links replace the old back link and the small header chip.
assert.doesNotMatch(browserPage, /browser-area-action|browser-back/);

// The Extensions page renders the same tabs and actions through the same components.
const overviewSource = readFileSync(new URL("./extensions-overview.tsx", import.meta.url), "utf8");
assert.match(overviewSource, /navigation=\{<ExtensionsAreaNav active="extensions" \/>\}/);
assert.match(overviewSource, /contributeHref=\{COMMAND_EXTENSION_CONTRIBUTE_HREF\}/);
assert.doesNotMatch(overviewSource, /BrowserAreaHeaderLink|sponsor-extension-action/);

// The shared header renders the links and actions side by side, with no tab roles.
const header = renderToStaticMarkup(
  createElement(WorkspacePageHeader, {
    title: "Extensions",
    navigation: createElement(ExtensionsAreaNav, { active: "extensions" }),
    actions: createElement(ExtensionPromoteActions, { contributeHref: COMMAND_EXTENSION_CONTRIBUTE_HREF, contributeLabel: "Contribute an extension" }),
  }),
);
assert.match(header, /guard-page-header__toolbar guard-page-header__toolbar--nav/);
assert.match(header, /guard-page-header__nav/);
assert.match(header, /guard-page-header__actions/);
assert.doesNotMatch(header, /role="tab(list)?"/);
assert.match(header, /<a[^>]*aria-current="page"[^>]*>Extensions<\/a>|<a[^>]*>Extensions<\/a>/);
assert.equal((header.match(/aria-current="page"/g) ?? []).length, 1);

console.log("extensions-area tests passed");
