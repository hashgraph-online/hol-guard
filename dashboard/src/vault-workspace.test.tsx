import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import assert from "node:assert/strict";

import { VaultWorkspace } from "./vault-workspace";

const navigations: string[] = [];
const html = renderToStaticMarkup(
  createElement(VaultWorkspace, {
    onNavigate: (pathname: string) => navigations.push(pathname),
  }),
);

assert.match(html, /Native vault · private by default/);
assert.match(html, /Provider connections/);
assert.match(html, /External vault providers/);
assert.match(html, /Not yet available/);
assert.match(html, /Contribution guide/);
assert.doesNotMatch(html, /Coming later|keeps provider credentials/i);
assert.match(html, /Keep API keys where your agents can&#x27;t read them\./);
assert.match(html, /Why set it up/);
assert.match(html, /Without Vault/);
assert.match(html, /With Vault/);
assert.match(html, /Available now:/);
assert.match(html, /Coming next:/);
assert.doesNotMatch(html, /calm boundary|bounded sink|Review before delivery/i);
assert.doesNotMatch(html, /secret-value|fixture-value-7/i);

console.log("Vault workspace contract passed");
