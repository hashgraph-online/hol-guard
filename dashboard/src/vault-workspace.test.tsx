import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import assert from "node:assert/strict";

import { VaultWorkspace } from "./vault-workspace";
import { SecurityBoundaryFigure } from "./vault/security-boundary-figure";

const navigations: string[] = [];
const html = renderToStaticMarkup(
  createElement(VaultWorkspace, {
    onNavigate: (pathname: string) => navigations.push(pathname),
  }),
);

assert.match(html, /Native vault · private by default/);
assert.match(html, /Import \.env file/);
assert.match(html, /Add single secret/);
assert.doesNotMatch(html, /Add via terminal/);
assert.match(html, /Keep API keys where your agents can&#x27;t read them\./);
assert.match(html, /How Vault keeps keys out of agent reach/);
assert.match(html, /boundary figure, three claims, and the honest limit/);
assert.doesNotMatch(html, /Why set it up|Without Vault|With Vault/);
assert.match(html, /Coming next:/);
assert.match(html, /127\.0\.0\.1 loopback only/);
assert.match(html, /AES-256-GCM/);
assert.doesNotMatch(html, /Provider connections|External vault providers|Contribution guide/);
assert.match(html, /Fig\. 1/);
assert.doesNotMatch(html, /calm boundary|bounded sink|Review before delivery/i);
assert.doesNotMatch(html, /secret-value|fixture-value-7/i);

const figureHtml = renderToStaticMarkup(
  createElement(SecurityBoundaryFigure, {
    backend: "macos-keychain",
    backendAvailable: true,
  }),
);
assert.match(figureHtml, /macOS Keychain is ready on this machine\./);
assert.match(figureHtml, /Coding agents, transcripts, and receipts/);
assert.match(figureHtml, /Browser storage, telemetry, and hol\.org/);

console.log("Vault workspace contract passed");
