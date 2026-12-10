import { renderToStaticMarkup } from "react-dom/server";

import { NetworkWorkspace } from "./network-workspace";

function assert(condition: boolean, message: string): void {
  if (!condition) throw new Error(message);
}

const stable = renderToStaticMarkup(
  <NetworkWorkspace alphaEligible={false} enabled={false} onNavigate={() => undefined} />,
);
assert(stable.includes("Networks are unavailable in this build"), "stable builds show the unavailable state");
assert(!stable.includes("Start setup"), "stable builds do not expose setup actions");

const disabled = renderToStaticMarkup(
  <NetworkWorkspace alphaEligible={true} enabled={false} onNavigate={() => undefined} />,
);
assert(disabled.includes("Enable Agent Networks in Settings"), "eligible builds explain the disabled toggle state");
assert(disabled.includes("Open Experimental features"), "eligible disabled builds link to Experimental features");

const enabled = renderToStaticMarkup(
  <NetworkWorkspace alphaEligible={true} enabled onNavigate={() => undefined} />,
);
assert(enabled.includes("Build a trusted space for agents."), "enabled alpha builds show the Network workspace");
assert(enabled.includes("Alpha"), "enabled alpha builds label the workspace as Alpha");
assert(enabled.includes('aria-label="Network sections"'), "Network tabs expose a screen-reader label");
assert(!enabled.includes("plaintext"), "the dashboard does not render plaintext Network content");

const join = renderToStaticMarkup(
  <NetworkWorkspace alphaEligible enabled route="/networks/join" onNavigate={() => undefined} />,
);
assert(join.includes("Create join request"), "the join route creates the local MLS request");
assert(join.includes("Paste the invite from the owner"), "the join route accepts a prepared invite");
assert(!stable.includes("Create join request"), "stable never shows pairing controls");

console.log("network-workspace.test.tsx: all assertions passed");
