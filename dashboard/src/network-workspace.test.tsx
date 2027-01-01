import { renderToStaticMarkup } from "react-dom/server";
import { teamThatFits } from "./network-quick-run";
import type { ContextWorkspaceScope } from "./context-assistance/workspaces-api";

import { NetworkJoinPanel, NetworkMembershipUpdateHistory, readNetworkJoinRequest } from "./network-pairing";
import { NetworkWorkspace } from "./network-workspace";
import { NetworkWorkRow } from "./network-work-panel";
import type { AgentNetworkWorkItem } from "./guard-api";
import { NetworkEnrollmentPanel } from "./network-enrollment";
import { NetworkContextComposer } from "./network-context-composer";
import { readInvite } from "./network-enrollment-api";
import { networkLabels } from "./network-choice-labels";

function assert(condition: boolean, message: string): void {
  if (!condition) throw new Error(message);
}

const design = { display_name: "Design", network_id: "network-" + "a".repeat(32) };
const other = { display_name: "Ｄesign", network_id: "network-" + "b".repeat(32) };
const lookalike = { display_name: "Design · aaaaaa", network_id: "third" };
const label = networkLabels([design, other, lookalike]);
assert(networkLabels([design])(design) === "Design", "unique names need no identifier");
assert(label(design) === "Design · aaaaaa", "duplicate names use a compact code");
assert(label(other) === "Ｄesign · bbbbbb", "normalize names for comparison only");
assert(label(lookalike) !== label(design), "a typed code cannot impersonate the generated label");
const collision = { ...other, network_id: "network-" + "b".repeat(26) + "aaaaaa" };
const distinct = networkLabels([design, collision]);
assert(distinct(design).split(" · ")[1] !== distinct(collision).split(" · ")[1], "colliding codes stay distinct");

const manual = {
  network_id: "room", display_name: "Room", invite_id: "entry", expires_at: "2031-01-01",
  owner_public_key: "key", owner_fingerprint_sha256: "a".repeat(64), signature: "proof",
  mls_welcome: "welcome", mls_ratchet_tree: "tree", mls_material_signature: "signature",
};
const route = { device: "first", owner: "uaid:first", recipient: "uaid:second", signature: "proof" };
assert(readInvite(JSON.stringify(manual)), "manual invitations remain valid");
const parseRoute = (reply_route: unknown) => readInvite(JSON.stringify({ ...manual, reply_route }));
assert(parseRoute(route)?.reply_route?.owner === route.owner, "preserve the signed reply address through preview");
for (const malformed of [null, [], { ...route, signature: "" }, { ...route, extra: true }, { ...route, owner: "a".repeat(513) }]) {
  assert(!parseRoute(malformed), "reject malformed or unbounded reply routes");
}

function renderWork(state: AgentNetworkWorkItem["state"], busy = false, control?: AgentNetworkWorkItem["pending_control"]) {
  const timestamp = "2020-02-01T00:00:00Z";
  return renderToStaticMarkup(<NetworkWorkRow busy={busy} onAction={() => undefined} work={{
    work_id: "plan-7", mode: "plan", state, budget_units: 12, deadline_at: timestamp, pending_control: control,
    created_at: timestamp, updated_at: timestamp, result_digest: state === "completed" ? "a".repeat(64) : null,
  }} />);
}

assert(renderWork("approved").includes('aria-label="Cancel plan-7"'), "approval can be canceled before start");
const runningWork = renderWork("running");
assert(["Pause", "Stop", "Mark expired"].every(label => runningWork.includes('aria-label="' + label + ' plan-7"')),
  "overdue running work retains stop controls and can expire");
assert(!runningWork.includes("Cancel") && renderWork("running", true).includes("disabled"), "work controls respect state and pending changes");
const completedWork = renderWork("completed");
const pausing = renderWork("running", false, { action: "pause", requested_at: new Date().toISOString() });
assert(pausing.includes("Pause requested") && !pausing.includes("Paused") && pausing.includes("Stop plan-7") && !pausing.includes("Pause plan-7"),
  "only a confirmed receipt can show a paused state and stop remains available");
const uncertain = renderWork("running", false, { action: "stop", requested_at: "2020-01-01T00:00:00Z" });
assert(uncertain.includes("Status unknown") && !uncertain.includes("Stopped") && !uncertain.includes("<button"),
  "a timed out stop is never replayed or shown as complete");
assert(!completedWork.includes("<button") && completedWork.includes("a".repeat(64)), "completed work shows its result digest without controls");

const stable = renderToStaticMarkup(
  <NetworkWorkspace alphaEligible={false} enabled={false} onNavigate={() => undefined} />,
);
assert(stable.includes("Clusters are unavailable in this build"), "stable builds show the unavailable state");
assert(!stable.includes("Start setup"), "stable builds do not expose setup actions");

const disabled = renderToStaticMarkup(
  <NetworkWorkspace alphaEligible={true} enabled={false} onNavigate={() => undefined} />,
);
assert(disabled.includes("Turn on Clusters"), "eligible builds turn Clusters on in place");
assert(disabled.includes("See this in Settings"), "eligible disabled builds still link to the setting");

const enabled = renderToStaticMarkup(
  <NetworkWorkspace alphaEligible={true} enabled onNavigate={() => undefined} />,
);
assert(enabled.includes("Your Clusters"), "enabled alpha builds show the Cluster chooser");
assert(!enabled.includes("Work together in Clusters"), "wait for membership before showing first-use guidance");
assert(enabled.includes("Alpha"), "enabled alpha builds label the workspace as Alpha");
assert(enabled.includes('aria-label="Cluster sections"'), "Cluster tabs expose a screen-reader label");
assert(!enabled.includes("plaintext"), "the dashboard does not render plaintext Cluster content");

const checking = renderToStaticMarkup(
  <NetworkWorkspace alphaEligible enabled route="/clusters/join" onNavigate={() => undefined} />,
);
assert(checking.includes("Checking local access") && !checking.includes("Create join request"),
  "wait for local status before creating a join request");
const join = renderToStaticMarkup(<NetworkJoinPanel onJoined={() => undefined} onUnconfirmed={() => undefined} />);
assert(join.includes("Create join request"), "the join route creates the local MLS request");
assert(join.includes("I already have an invite"), "the join route accepts a prepared invite");
assert(!stable.includes("Create join request"), "stable never shows pairing controls");
assert(join.includes("One-time relay pairing code"), "the enabled join route offers relay pairing");
assert(join.includes('type="password"'), "the code input masks the credential");
assert(!stable.includes("One-time relay pairing code"), "stable never shows relay pairing");
assert(!disabled.includes("One-time relay pairing code"), "alpha defaults to hidden relay pairing");

const ownerRecovery = renderToStaticMarkup(<NetworkMembershipUpdateHistory networkId="fixture" rekeyEpoch={7} />);
assert(ownerRecovery.includes("Refresh Cluster keys"), "owners can refresh keys if another member exhausts its send window");
assert(!ownerRecovery.includes("to keep sending context"), "only an exhausted owner gets a send-window warning");

const unpairedContext = renderToStaticMarkup(
  <NetworkContextComposer networkId="fixture-network" recipients={[]} workspaces={[]} gate={null} />,
);
assert(unpairedContext === "", "context sharing is hidden until a recipient has a verified relay address");
const pairedContext = renderToStaticMarkup(
  <NetworkContextComposer networkId="fixture-network" recipients={[{ key_id: "fixture-peer", uaid: "uaid:aid:fixture-peer" }]} workspaces={[]} gate={null} />,
);
assert(pairedContext.includes("Choose a project for sending"), "context sharing requires a CIGAR project");
assert(pairedContext.includes("uaid:aid:fixture-peer"), "the recipient address is visible for review");
const pendingContext = renderToStaticMarkup(
  <NetworkContextComposer networkId="fixture-network" recipients={[]} workspaces={[]} gate={null}
    pendingSends={[{ message_id: "fixture-message", state: "approved", recipient_uaid: "uaid:aid:fixture-peer",
      expires_at: "2030-04-02T09:00:00Z",
      binding: { network_id: "fixture-network", recipient_key_id: "fixture-peer", effect_digest: "a".repeat(64) } }]} />,
);
assert(pendingContext.includes("Resume delivery"), "an already-approved send can resume when the composer remounts");
assert(pendingContext.includes("2030-04-02T09:00:00Z"), "the saved send retains its original deadline");
assert(!pendingContext.includes("Approve and send"), "recovering a saved approval does not enable a new send");

const address = "uaid:aid:member-example";
const enrolledAddress = `${address};uid=member;registry=hol;proto=a2a;nativeId=runtime%3Afixture`;
assert(readNetworkJoinRequest(JSON.stringify({ key_package: "abc123-_", relay_uaid: enrolledAddress }))?.relay_uaid === enrolledAddress,
  "join requests preserve the entire registered address");
const enrollment = renderToStaticMarkup(<NetworkEnrollmentPanel />);
assert(enrollment.includes("Update Guard") && !enrollment.includes('type="password"'), "a legacy daemon must be upgraded before enrollment");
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

const used = (app: string, workspace = "/elsewhere") => ({ app, workspace, scope_id: app, revoked: false }) as unknown as ContextWorkspaceScope;
const fits = (apps: string[], scopes: ContextWorkspaceScope[], limit: number, expandable: boolean) =>
  JSON.stringify(teamThatFits(apps, scopes, "/home/Guard Cluster", limit, expandable));
assert(fits(["codex", "omp"], [], 2, false) === '{"apps":["codex","omp"],"expand":false}', "both apps start when there is room");
assert(fits(["codex", "omp"], [], 1, true) === '{"apps":["codex","omp"],"expand":true}', "an unused limit grows to fit both apps");
assert(fits(["codex", "omp"], [used("cursor")], 2, true) === '{"apps":["codex"],"expand":false}', "a connected project is never closed to make room");
assert(fits(["codex"], [used("cursor")], 1, true) === "null", "no room stops before anything changes");
