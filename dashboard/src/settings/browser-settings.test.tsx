import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { BROWSER_AREA_HREF } from "../browser-area/browser-area-model";
import { BrowserAskLimitField, BrowserRulesFields, BrowserSettings, BrowserSettingsLink } from "./browser-settings";
import { localSettingsNavItems } from "./settings-ia";

// The tab is reachable from Settings navigation, with a short label for the mobile tab bar.
const item = localSettingsNavItems.find((entry) => entry.key === "browser");
assert.ok(item, "Settings lists a Browser tab");
assert.equal(item.label, "Browser");
assert.equal(item.group, "local");

// It points back to the daily page and holds the two setup sections, each under its own heading.
const link = renderToStaticMarkup(createElement(BrowserSettingsLink));
assert.match(link, new RegExp(`href="${BROWSER_AREA_HREF}"`));
const tab = renderToStaticMarkup(createElement(BrowserSettings));
assert.match(tab, /Security providers/);
assert.match(tab, /Driver profiles/);
assert.match(tab, new RegExp(`href="${BROWSER_AREA_HREF}"`));

// The ask limit shows the default until someone sets one, and a managed limit cannot be edited.
const limit = (value: number | undefined, locked: boolean) =>
  renderToStaticMarkup(createElement(BrowserAskLimitField, { value, locked, onChange: () => undefined }));
assert.match(limit(undefined, false), /value="5"/);
assert.match(limit(12, false), /value="12"/);
assert.doesNotMatch(limit(12, false), /disabled=""/);
assert.match(limit(3, true), /disabled=""[\s\S]*Your organization sets this limit/);

// Each rule shows its default until someone sets it, and a locked one cannot be switched.
const rules = (values: Record<string, boolean>, locked: boolean) =>
  renderToStaticMarkup(createElement(BrowserRulesFields, { values, locked: () => locked, onChange: () => undefined }));
const checks = (markup: string) => [...markup.matchAll(/aria-checked="(true|false)"/g)].map((match) => match[1]);
assert.deepEqual(checks(rules({}, false)), ["true", "false", "false", "false", "false"]);
assert.deepEqual(checks(rules({ browser_own_browser_allowed: false, browser_relay_required: true }, false)), ["false", "false", "false", "true", "false"]);
assert.doesNotMatch(rules({}, false), /disabled=""/);
assert.equal(rules({}, true).match(/disabled=""/g)?.length, 5);
assert.match(rules({}, true), /Your organization sets this\./);

console.log("browser-settings tests passed");
