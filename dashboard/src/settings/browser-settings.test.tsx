import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { BROWSER_AREA_HREF } from "../browser-area/browser-area-model";
import { BrowserSettings, BrowserSettingsLink } from "./browser-settings";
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

console.log("browser-settings tests passed");
