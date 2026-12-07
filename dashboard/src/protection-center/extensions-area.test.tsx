import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { BrowserAreaWorkspace } from "../browser-area/browser-area-workspace";
import { WorkspacePageHeader } from "../workspace-page-header";
import {
  BROWSER_DRIVER_CONTRIBUTE_HREF,
  COMMAND_EXTENSION_CONTRIBUTE_HREF,
  EXTENSIONS_AREA_TABS,
  ExtensionPromoteActions,
} from "./extensions-area";
import { advertiseUrl } from "./extensions-discover-model";

const REPO_DOCS = "https://github.com/hashgraph-online/hol-guard/blob/main/docs/guard/extensions/";

// The contribution guides are the ones the repository ships, and they exist.
assert.equal(COMMAND_EXTENSION_CONTRIBUTE_HREF, `${REPO_DOCS}contributing.md`);
assert.equal(BROWSER_DRIVER_CONTRIBUTE_HREF, `${REPO_DOCS}browser-driver-contributing.md`);
for (const href of [COMMAND_EXTENSION_CONTRIBUTE_HREF, BROWSER_DRIVER_CONTRIBUTE_HREF]) {
  const file = href.slice(href.lastIndexOf("/") + 1);
  assert.doesNotThrow(
    () => readFileSync(new URL(`../../../docs/guard/extensions/${file}`, import.meta.url)),
    `docs/guard/extensions/${file} exists`,
  );
}

// Both areas share one tab set with distinct ids.
assert.deepEqual(EXTENSIONS_AREA_TABS.map((tab) => tab.value), ["extensions", "browser"]);
assert.equal(new Set(EXTENSIONS_AREA_TABS.map((tab) => tab.id)).size, EXTENSIONS_AREA_TABS.length);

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
assert.equal(
  advertiseUrl("extensions_header"),
  "https://hol.org/guard/extensions/advertise?source=guard_local&intent=extension-promotion&placement=extensions_header",
);

// The Browser page uses the shared full-width container, the shared header tabs, and the shared actions.
const browserPage = renderToStaticMarkup(createElement(BrowserAreaWorkspace));
const rootClass = /<div class="([^"]*)" data-testid="browser-area-workspace"/.exec(browserPage)?.[1] ?? "";
assert.match(rootClass, /\bw-full\b/);
assert.doesNotMatch(rootClass, /max-w-|mx-auto/);
assert.match(browserPage, /<h1[^>]*>Browser<\/h1>/);
assert.match(browserPage, /guard-page-header__tabs--compact/);
assert.match(browserPage, /id="extensions-area-tab-browser"[^>]*aria-selected="true"/);
assert.match(browserPage, /id="extensions-area-tab-extensions"[^>]*aria-selected="false"/);
const browserHrefs = actionHrefs(browserPage);
assert.equal(browserHrefs["contribute-extension-action"], BROWSER_DRIVER_CONTRIBUTE_HREF);
assert.equal(browserHrefs["sponsor-extension-action"], advertiseUrl("extensions_header"));
assert.equal(browserHrefs["browser-settings-action"], "/settings?section=browser");
// The tabs replace the old back link and the small header chip.
assert.doesNotMatch(browserPage, /href="\/extensions"/);
assert.doesNotMatch(browserPage, /browser-area-action/);

// The Extensions page renders the same tabs and actions through the same components.
const overviewSource = readFileSync(new URL("./extensions-overview.tsx", import.meta.url), "utf8");
assert.match(overviewSource, /tabs=\{EXTENSIONS_AREA_TABS\}/);
assert.match(overviewSource, /activeTab="extensions"/);
assert.match(overviewSource, /\bcompactTabs\b/);
assert.match(overviewSource, /contributeHref=\{COMMAND_EXTENSION_CONTRIBUTE_HREF\}/);
assert.doesNotMatch(overviewSource, /BrowserAreaHeaderLink|sponsor-extension-action/);

// The shared header renders tabs and actions side by side.
const header = renderToStaticMarkup(
  createElement(WorkspacePageHeader, {
    title: "Extensions",
    compactTabs: true,
    tabs: EXTENSIONS_AREA_TABS,
    activeTab: "extensions",
    onTabChange: () => undefined,
    actions: createElement(ExtensionPromoteActions, { contributeHref: COMMAND_EXTENSION_CONTRIBUTE_HREF, contributeLabel: "Contribute an extension" }),
  }),
);
assert.match(header, /role="tablist"/);
assert.match(header, /guard-page-header__tabs guard-page-header__tabs--compact/);
assert.match(header, /guard-page-header__actions/);

console.log("extensions-area tests passed");
