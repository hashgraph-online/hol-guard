import { renderToStaticMarkup } from "react-dom/server";

import { NetworkMembershipUpdateHistory, readNetworkJoinRequest } from "./network-pairing";
import { NetworkWorkspace } from "./network-workspace";
import { NetworkEnrollmentPanel } from "./network-enrollment";
import { NetworkContextComposer } from "./network-context-composer";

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
assert(join.includes("One-time relay pairing code"), "the enabled join route offers relay pairing");
assert(join.includes('type="password"'), "the code input masks the credential");
assert(!stable.includes("One-time relay pairing code"), "stable never shows relay pairing");
assert(!disabled.includes("One-time relay pairing code"), "alpha defaults to hidden relay pairing");

const ownerRecovery = renderToStaticMarkup(<NetworkMembershipUpdateHistory networkId="fixture" rekeyEpoch={7} />);
assert(ownerRecovery.includes("Refresh Network keys"), "owners can refresh keys if another member exhausts its send window");
assert(!ownerRecovery.includes("to keep sending context"), "only an exhausted owner gets a send-window warning");

const unpairedContext = renderToStaticMarkup(
  <NetworkContextComposer networkId="fixture-network" recipients={[]} workspaces={[]} gate={null} />,
);
assert(unpairedContext === "", "context sharing is hidden until a recipient has a verified relay address");
const pairedContext = renderToStaticMarkup(
  <NetworkContextComposer networkId="fixture-network" recipients={[{ key_id: "fixture-peer", uaid: "uaid:aid:fixture-peer" }]} workspaces={[]} gate={null} />,
);
assert(pairedContext.includes("Open a CIGAR project to approve a send"), "context sharing requires a CIGAR project");
assert(pairedContext.includes("uaid:aid:fixture-peer"), "the recipient address is visible for review");
const pendingContext = renderToStaticMarkup(
  <NetworkContextComposer networkId="fixture-network" recipients={[]} workspaces={[]} gate={null}
    pendingSends={[{ message_id: "fixture-message", state: "approved", recipient_uaid: "uaid:aid:fixture-peer",
      binding: { effect_digest: "a".repeat(64) } }]} />,
);
assert(pendingContext.includes("Resume delivery"), "an already-approved send can resume when the composer remounts");
assert(!pendingContext.includes("Approve and send"), "recovering a saved approval does not enable a new send");

const address = "uaid:aid:member-example";
const enrolledAddress = `${address};uid=member;registry=hol;proto=a2a;nativeId=runtime%3Afixture`;
assert(readNetworkJoinRequest(JSON.stringify({ key_package: "abc123-_", relay_uaid: enrolledAddress }))?.relay_uaid === enrolledAddress,
  "join requests preserve the entire registered address");
const enrollment = renderToStaticMarkup(<NetworkEnrollmentPanel />);
assert(enrollment.includes('type="password"') && enrollment.includes("Get registration quote"), "enrollment starts with a masked key and a quote");
assert(!stable.includes("Get registration quote") && !disabled.includes("Get registration quote"), "enrollment is alpha opt-in only");
assert(readNetworkJoinRequest(" abc123-_ ")?.key_package === "abc123-_",
  "existing plain join requests remain valid");
assert(readNetworkJoinRequest(JSON.stringify({ key_package: "abc123-_", relay_uaid: address }))?.relay_uaid === address,
  "relay join requests preserve the full address for owner confirmation");
assert(readNetworkJoinRequest(JSON.stringify({ key_package: "abc123", relay_uaid: address, token: "unexpected" })) === null,
  "relay join requests reject extra fields");
assert(readNetworkJoinRequest(JSON.stringify({ key_package: "abc123", relay_uaid: "uaid:bad address" })) === null,
  "relay join requests reject malformed addresses");
assert(readNetworkJoinRequest("a".repeat(44_000)) === null, "join requests enforce the encoded key package bound");

console.log("network-workspace.test.tsx: all assertions passed");
