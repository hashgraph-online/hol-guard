import { useState } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { GuardApprovalRequest } from "./guard-types";
import {
  TemporaryMcpApprovalControls,
} from "./temporary-mcp-approval-controls";
import {
  buildTemporaryMcpResolutionFields,
  defaultTemporaryMcpTarget,
  durableSiteGrantFields,
  parseTemporaryMcpApproval,
  temporaryMcpAllowButtonLabel,
  temporaryMcpApprovalOptions,
  temporaryMcpDurationForPick,
  temporaryMcpDurationsFor,
  temporaryMcpExpiryLabel,
  temporaryMcpSummary,
  temporaryMcpTargetLabel,
  validTemporaryMcpSelection,
} from "./temporary-mcp-approval";
import { useTemporaryMcpGrant } from "./use-temporary-mcp-grant";

function assert(condition: boolean, message: string): void {
  if (!condition) throw new Error(message);
}

const request = {
  request_id: "mcp-request",
  temporary_mcp_approval: {
    eligible: true,
    server_name: "chrome-devtools",
    server_identity_hash: "sha256-secret-binding",
    category: "browser_inspection",
    target_label: "hol.org",
    allowed_targets: ["exact", "category", "server"],
    allowed_durations: ["once", "15m", "1h", "5h"],
    hard_risk_exclusions: ["browser_privileged", "browser_transfer"],
  },
} as GuardApprovalRequest;

const options = temporaryMcpApprovalOptions(request);
assert(options !== null, "eligible backend metadata produces temporary approval options");
if (options === null) throw new Error("options unexpectedly unavailable");
assert(defaultTemporaryMcpTarget(options) === "category", "capability is the bounded default target");
assert(temporaryMcpDurationForPick(options, "category", "session") === "once", "a target that takes once is picked for once");
assert(temporaryMcpAllowButtonLabel("5h") === "Allow for 5 hours", "CTA mirrors selected duration");
assert(
  temporaryMcpSummary(options, "category", "5h") === "Allow · chrome-devtools · Inspect · hol.org · 5 hours",
  "summary names server, capability, target, and duration",
);
assert(
  temporaryMcpExpiryLabel("1h", new Date("2026-07-21T12:00:00Z")) !== null,
  "bounded duration exposes an absolute expiry preview",
);
assert(temporaryMcpExpiryLabel("once") === null, "one-time approval has no expiry preview");

const fields = buildTemporaryMcpResolutionFields(options, "server", "5h");
assert(fields.mcp_grant_target === "server", "resolution binds the selected MCP target");
assert(fields.mcp_grant_duration === "5h", "resolution binds the selected duration");
assert(
  Object.keys(buildTemporaryMcpResolutionFields(options, "category", "once")).length === 0,
  "one-time approval uses the existing exact one-shot path",
);
assert(
  Object.keys(buildTemporaryMcpResolutionFields(options, "category", "1h", true)).length === 0,
  "permanent exact-action approval never submits conflicting timed grant fields",
);
const refreshedOptions = {
  ...options,
  allowed_targets: ["exact"] as const,
  allowed_durations: ["15m"] as const,
};
const refreshedSelection = validTemporaryMcpSelection(refreshedOptions, "server", "5h");
assert(refreshedSelection.target === "exact", "refreshed options replace a stale target");
assert(refreshedSelection.duration === "once", "a stale duration falls back to this call only, never to another grant");

const openedGate = {
  ...refreshedOptions,
  allowed_targets: ["session-site", "site-verb"] as const,
  allowed_durations: ["session", "always"] as const,
};
const replaced = validTemporaryMcpSelection(openedGate, "own-browser-session", "session");
assert(replaced.target !== "own-browser-session", "a target the card stopped offering is replaced");
assert(replaced.duration === "once", "the replacement never takes over the duration of the reviewer's pick");

const siteRequest = {
  request_id: "site-request",
  temporary_mcp_approval: {
    eligible: true,
    server_name: "playwright",
    server_identity_hash: "sha256-site-binding",
    category: "browser_navigation",
    target_label: "docs.example.test",
    allowed_targets: ["exact", "category", "server", "session-site", "site-category", "site", "site-group"],
    allowed_durations: ["once", "15m", "1h", "5h", "session"],
    hard_risk_exclusions: ["browser_privileged"],
  },
} as GuardApprovalRequest;
const siteOptions = temporaryMcpApprovalOptions(siteRequest);
if (siteOptions === null) throw new Error("site options unexpectedly unavailable");
assert(siteOptions.allowed_targets.length === 7, "site targets survive parsing");
assert(siteOptions.allowed_durations.includes("session"), "session duration survives parsing");
assert(defaultTemporaryMcpTarget(siteOptions) === "site-category", "a site card defaults to the capability on the site");
assert(
  !temporaryMcpDurationsFor(siteOptions, "site-category").includes("session"),
  "session pairs only with the session-site target",
);
assert(temporaryMcpDurationsFor(siteOptions, "session-site").includes("session"), "session-site offers the session");
assert(
  validTemporaryMcpSelection(siteOptions, "site-category", "session").duration === "once",
  "a session pick on another target falls back to Allow once",
);
assert(
  Object.keys(buildTemporaryMcpResolutionFields(siteOptions, "site", "session")).length === 0,
  "a session duration is never submitted with another target",
);
assert(
  temporaryMcpSummary(siteOptions, "session-site", "session") ===
    "Allow · playwright · Open and read pages · docs.example.test · This session",
  "a reading card's session grant names reading only",
);
assert(
  temporaryMcpSummary({ ...siteOptions, category: "browser_interaction" }, "session-site", "session") ===
    "Allow · playwright · Routine tools · docs.example.test · This session",
  "an acting card's session grant names routine tools",
);
assert(temporaryMcpTargetLabel("site-category", siteOptions) === "Navigate on docs.example.test", "site-category names verb and site");
assert(temporaryMcpTargetLabel("site", siteOptions) === "Routine calls on docs.example.test", "site names the site");
assert(temporaryMcpTargetLabel("site-group", siteOptions).includes("related sites"), "site-group names the related sites");
assert(temporaryMcpTargetLabel("session-site", siteOptions).includes("browser session"), "session-site names the session");
assert(temporaryMcpAllowButtonLabel("session") === "Allow for this session", "session CTA names the session");
assert(temporaryMcpExpiryLabel("session", new Date("2026-07-21T12:00:00Z")) !== null, "session grant shows its upper bound");
{
  const gate = {
    ...siteOptions,
    allowed_targets: ["session-site", "own-browser-session", "own-browser"] as typeof siteOptions.allowed_targets,
    allowed_durations: ["once", "15m", "1h", "5h", "session", "always"] as typeof siteOptions.allowed_durations,
  };
  const parsed = parseTemporaryMcpApproval({ eligible: true, ...gate });
  assert(parsed?.allowed_targets.length === 3, "both gate targets are read");
  assert(temporaryMcpDurationsFor(gate, "own-browser-session").join() === "session", "the session gate takes only the session");
  assert(temporaryMcpDurationsFor(gate, "own-browser").join() === "always", "the standing gate takes only always");
  assert(!temporaryMcpDurationsFor(gate, "session-site").includes("always"), "a site never takes the gate's always");
  assert(
    temporaryMcpSummary(gate, "own-browser-session", "session") === "Allow · playwright · Use your own browser · This session",
    "the gate summary names your own browser and no site",
  );
  const now = new Date("2026-07-21T12:00:00Z");
  assert(
    temporaryMcpExpiryLabel("session", now, "own-browser-session") !== temporaryMcpExpiryLabel("session", now, "session-site"),
    "the gate shows its own upper bound",
  );
  assert(durableSiteGrantFields(gate) === null, "the Always button never files the standing gate");
  for (const gateTarget of ["own-browser-session", "own-browser"] as const) {
    const gateOnly = {
      ...siteRequest,
      temporary_mcp_approval: { ...siteRequest.temporary_mcp_approval, ...gate, allowed_targets: [gateTarget] },
    } as GuardApprovalRequest;
    const seen: { current: ReturnType<typeof useTemporaryMcpGrant> | null } = { current: null };
    const Probe = () => {
      const grant = useTemporaryMcpGrant(gateOnly, "gate-only", false);
      seen.current = grant;
      return grant.options === null ? null : (
        <TemporaryMcpApprovalControls
          options={grant.options}
          target={grant.target}
          duration={grant.duration}
          onTargetChange={grant.setTarget}
          onDurationChange={grant.setDuration}
        />
      );
    };
    const markup = renderToStaticMarkup(<Probe />);
    assert(seen.current?.target === gateTarget, "a card with one gate shows that gate");
    assert(Object.keys(seen.current?.fields ?? { filed: true }).length === 0, "the gate is never filed before it is picked");
    assert(seen.current?.allowLabel === null, "the Allow button stays on this call only");
    assert(markup.includes("This call only"), "the summary says the choice covers this call only");
    assert(markup.includes('value="once"'), "once can be picked again");
    const picked = temporaryMcpDurationForPick(gate, gateTarget, "once");
    assert(
      Object.keys(buildTemporaryMcpResolutionFields(gate, gateTarget, picked)).length === 2,
      "picking the gate files it",
    );
  }
  const sessionNote = renderToStaticMarkup(
    <TemporaryMcpApprovalControls
      options={gate}
      target="own-browser-session"
      duration="session"
      onTargetChange={() => undefined}
      onDurationChange={() => undefined}
    />,
  );
  assert(sessionNote.includes("Covers this agent session only"), "the gate names the agent session, not a browser session");
}
const siteFields = buildTemporaryMcpResolutionFields(siteOptions, "session-site", "session");
assert(siteFields.mcp_grant_target === "session-site", "resolution binds a site target");
assert(siteFields.mcp_grant_duration === "session", "resolution binds the session duration");
const unknownTarget = {
  ...siteRequest,
  temporary_mcp_approval: { ...siteRequest.temporary_mcp_approval, allowed_targets: ["deny-site"], allowed_durations: ["15m"] },
} as unknown as GuardApprovalRequest;
assert(temporaryMcpApprovalOptions(unknownTarget) === null, "an unknown target is dropped, never offered");
const sharedProfile = {
  ...siteRequest,
  temporary_mcp_approval: {
    ...siteRequest.temporary_mcp_approval,
    allowed_targets: ["session-site"],
    allowed_durations: ["once", "15m", "1h", "5h", "session"],
  },
} as GuardApprovalRequest;
const sharedOptions = temporaryMcpApprovalOptions(sharedProfile);
if (sharedOptions === null) throw new Error("shared-profile options unexpectedly unavailable");
assert(defaultTemporaryMcpTarget(sharedOptions) === "session-site", "a shared-profile card offers only the session site");
const siteHtml = renderToStaticMarkup(
  <TemporaryMcpApprovalControls
    options={siteOptions}
    target="session-site"
    duration="session"
    onTargetChange={() => undefined}
    onDurationChange={() => undefined}
  />,
);
assert(siteHtml.includes("This session"), "session duration is offered");
assert(siteHtml.includes("current browser session only"), "session-site explains its reach");
assert(siteHtml.includes("Clicking and typing there ask first"), "a reading card says acting asks again");
assert(siteHtml.includes("at the latest"), "session duration shows its upper bound");
assert(siteHtml.includes("sm:grid-cols-5"), "five durations fit one row");
assert(!siteHtml.includes("sha256-site-binding"), "site card never renders the server fingerprint");

// BP-T063: the durable "Always allow <verb> on <site>" allow takes only `always`, and `always`
// pairs with no other target.
const durableRequest = {
  ...siteRequest,
  temporary_mcp_approval: {
    ...siteRequest.temporary_mcp_approval,
    verb: "click",
    allowed_targets: ["exact", "session-site", "site-verb", "site-category", "site"],
    allowed_durations: ["once", "15m", "1h", "5h", "session", "always"],
  },
} as GuardApprovalRequest;
const durableOptions = temporaryMcpApprovalOptions(durableRequest);
if (durableOptions === null) throw new Error("durable options unexpectedly unavailable");
assert(durableOptions.verb === "click", "the offered verb survives parsing");
assert(temporaryMcpDurationForPick(durableOptions, "site-verb", "once") === "always", "picking the durable target picks always");
assert(
  JSON.stringify(temporaryMcpDurationsFor(durableOptions, "site-verb")) === JSON.stringify(["always"]),
  "site-verb takes only always",
);
for (const target of ["exact", "session-site", "site-category", "site"] as const) {
  assert(!temporaryMcpDurationsFor(durableOptions, target).includes("always"), `${target} never takes always`);
}
assert(
  validTemporaryMcpSelection(durableOptions, "site-verb", "once").duration === "once",
  "site-verb stays on this call only until the reviewer picks it",
);
assert(
  Object.keys(buildTemporaryMcpResolutionFields(durableOptions, "site", "always")).length === 0,
  "always is never submitted with another target",
);
const durableFields = buildTemporaryMcpResolutionFields(durableOptions, "site-verb", "always");
assert(durableFields.mcp_grant_target === "site-verb", "resolution binds the durable target");
assert(durableFields.mcp_grant_duration === "always", "resolution binds the durable duration");
// The scoped Always card files the durable site grant; with none offered it saves the exact call only.
assert(
  JSON.stringify(durableSiteGrantFields(durableOptions)) === JSON.stringify(durableFields),
  "the Always card files the durable site grant when it is offered",
);
assert(durableSiteGrantFields(temporaryMcpApprovalOptions(siteRequest)) === null, "no durable offer, no site grant");
assert(durableSiteGrantFields(null) === null, "no options, no site grant");
assert(temporaryMcpTargetLabel("site-verb", durableOptions) === "Click on docs.example.test, always", "site-verb names verb and site");
assert(
  temporaryMcpTargetLabel("site-verb", { ...durableOptions, verb: "upload" }) ===
    "Upload ordinary files on docs.example.test, always",
  "a standing upload answer says that it covers ordinary files",
);
assert(temporaryMcpAllowButtonLabel("always") === "Always allow", "durable CTA says Always allow");
assert(temporaryMcpExpiryLabel("always") === null, "a durable allow has no expiry preview");
assert(
  temporaryMcpSummary(durableOptions, "site-verb", "always") === "Allow · playwright · Click · docs.example.test · Always",
  "the durable summary names the verb",
);
const durableHtml = renderToStaticMarkup(
  <TemporaryMcpApprovalControls
    options={durableOptions}
    target="site-verb"
    duration="always"
    onTargetChange={() => undefined}
    onDurationChange={() => undefined}
  />,
);
assert(durableHtml.includes("until you remove it"), "site-verb explains it lasts until removed");
assert(durableHtml.includes("Stays until you remove it"), "always explains it has no expiry");

type GrantProbe = ReturnType<typeof useTemporaryMcpGrant>;
function probeGrant(item: GuardApprovalRequest | null, suppressed: boolean): GrantProbe {
  let seen = null as GrantProbe | null;
  function Probe() {
    seen = useTemporaryMcpGrant(item, item?.request_id ?? null, suppressed);
    return null;
  }
  renderToStaticMarkup(<Probe />);
  if (seen === null) throw new Error("probe did not render");
  return seen;
}
const siteGrant = probeGrant(siteRequest, false);
assert(siteGrant.target === "site-category", "the review card preselects the capability on the site");
assert(Object.keys(siteGrant.fields).length === 0, "an untouched card submits no grant, so Allow stays once");
assert(siteGrant.allowLabel === null, "an untouched card keeps the scope's own allow label");
{
  // The gate opens from another card after the reviewer picked it here; then they pick a duration.
  const card = (targets: string[]) => ({
    ...siteRequest,
    temporary_mcp_approval: {
      ...siteRequest.temporary_mcp_approval,
      allowed_targets: targets,
      allowed_durations: ["once", "15m", "1h", "5h", "session", "always"],
    },
  }) as unknown as GuardApprovalRequest;
  const steps: GrantProbe[] = [];
  const Refreshed = () => {
    const [step, setStep] = useState(0);
    const targets = step === 0 ? ["session-site", "own-browser-session"] : ["session-site", "site-verb"];
    const grant = useTemporaryMcpGrant(card(targets), "refreshed", false);
    steps[step] = grant;
    if (step === 0) grant.setTarget("own-browser-session");
    if (step === 1) grant.setDuration("session");
    if (step < 2) setStep(step + 1);
    return null;
  };
  renderToStaticMarkup(<Refreshed />);
  assert(steps[1]?.duration === "once", "the refreshed card is back on this call only");
  assert(Object.keys(steps[1]?.fields ?? { filed: true }).length === 0, "the refresh files nothing");
  assert(steps[2]?.duration === "session", "a duration picked after the refresh is kept");
  assert(steps[2]?.fields.mcp_grant_target === steps[1]?.target, "it is filed for the target on screen");
}
{
  // Work handed to the browser tool's own agent: this site, this session, and nothing wider.
  const handed = { ...sharedOptions, category: "browser_privileged" };
  assert(!temporaryMcpTargetLabel("session-site", handed).includes("Routine"), "handed work is not called routine");
  assert(
    temporaryMcpSummary(handed, "session-site", "session").includes("Hand over work"),
    "the summary says work is handed over",
  );
  const handedHtml = renderToStaticMarkup(
    <TemporaryMcpApprovalControls
      options={handed}
      target="session-site"
      duration="session"
      onTargetChange={() => undefined}
      onDurationChange={() => undefined}
    />,
  );
  assert(handedHtml.includes("own agent, in this browser session only"), "the choice says who does the work");
  assert(!handedHtml.includes("Privileged browser access"), "the card does not rule out what it offers");
  assert(handedHtml.includes("Scripts in the page"), "scripts still ask");
}
const suppressedGrant = probeGrant(siteRequest, true);
assert(Object.keys(suppressedGrant.fields).length === 0, "a remembered or broader allow carries no grant");
assert(suppressedGrant.allowLabel === null, "a suppressed grant keeps the scope's own allow label");
const noGrant = probeGrant({ ...request, temporary_mcp_approval: null }, false);
assert(noGrant.options === null && Object.keys(noGrant.fields).length === 0, "a card without options offers no grant");

const malformed = {
  ...request,
  temporary_mcp_approval: { ...request.temporary_mcp_approval, server_identity_hash: "" },
} as GuardApprovalRequest;
assert(temporaryMcpApprovalOptions(malformed) === null, "missing stable server identity fails closed");
assert(
  temporaryMcpApprovalOptions({ ...request, temporary_mcp_approval: null }) === null,
  "legacy requests omit temporary controls",
);
const html = renderToStaticMarkup(
  <TemporaryMcpApprovalControls
    options={options}
    target="category"
    duration="5h"
    onTargetChange={() => undefined}
    onDurationChange={() => undefined}
  />,
);
assert(html.includes("<fieldset"), "duration and coverage use native fieldset semantics");
assert(html.includes('type="radio"'), "duration and coverage use keyboard-operable native radios");
assert(html.includes("How long should this choice last?"), "duration question is explicit");
assert(html.includes("What should it cover?"), "coverage question is explicit");
assert(html.includes("Privileged browser access"), "hard-risk boundary stays visible");
assert(html.includes("min-h-11"), "controls preserve 44px touch targets");
assert(!html.includes("sha256-secret-binding"), "stable server fingerprint is never rendered");

console.log("temporary-mcp-approval.test.tsx: all tests passed");
