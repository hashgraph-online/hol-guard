import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { normalizeSignedIn, signedInUse } from "./browser-area-signed-in";
import { SignedInSites } from "./browser-area-signed-in-section";

const sites = normalizeSignedIn({
  sites: [
    { site: "example-shop.com", kept_unix: 1_700_000_000, used_unix: 1_700_100_000, cookies: "planted-value" },
    { site: "example-news.com" },
    { kept_unix: 1 },
    null,
  ],
});
assert.deepEqual(sites, [
  { site: "example-shop.com", keptUnix: 1_700_000_000, usedUnix: 1_700_100_000 },
  { site: "example-news.com", keptUnix: null, usedUnix: null },
]);
assert.throws(() => normalizeSignedIn({}));
assert.match(signedInUse(sites[0]), /^Signed in .+, last used .+\.$/);
assert.equal(signedInUse(sites[1]), "Agents stay signed in here.");

const render = (props: Partial<Parameters<typeof SignedInSites>[0]>) =>
  renderToStaticMarkup(
    createElement(SignedInSites, { sites, loadError: null, forgotten: null, onForgotten: () => {}, onRetry: () => {}, ...props }),
  );
const markup = render({});
assert.match(markup, /aria-label="Forget the sign-in for example-shop\.com"/);
assert.doesNotMatch(markup, /planted-value/);
assert.match(render({ sites: [] }), /After you sign in for an agent/);
assert.match(render({ forgotten: "example-shop.com" }), /role="status"[^>]*>Forgot example-shop\.com\. Agents already at work/);
assert.equal(render({ sites: null }), "", "a Core without the route shows nothing");
const failed = render({ sites: null, loadError: "browser_signed_in_unreadable" });
assert.match(failed, /role="alert"/);
assert.match(failed, /Retry/);
