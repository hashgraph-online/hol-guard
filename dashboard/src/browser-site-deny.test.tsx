import { renderToStaticMarkup } from "react-dom/server";
import type { GuardApprovalRequest } from "./guard-types";
import {
  browserSiteDenyBlockLabel,
  browserSiteDenyOptions,
  browserSiteDenyTargetLabel,
  buildBrowserSiteDenyFields,
  defaultBrowserSiteDenyDuration,
  parseBrowserSiteDeny,
} from "./browser-site-deny";
import { BrowserSiteDenyControls } from "./temporary-mcp-approval-controls";
import { useBrowserSiteDeny } from "./use-temporary-mcp-grant";

function assert(condition: boolean, message: string): void {
  if (!condition) throw new Error(message);
}

const request = {
  request_id: "browser-request",
  browser_site_deny: {
    version: 1,
    site: "https://app.example.test",
    site_group: "example.test",
    allowed_targets: ["deny-site", "deny-site-group"],
    allowed_durations: ["session", "always"],
  },
} as unknown as GuardApprovalRequest;

const options = browserSiteDenyOptions(request);
if (options === null) throw new Error("the native offer produces site block options");
assert(options.site === "https://app.example.test", "the site is the native canonical origin");
assert(defaultBrowserSiteDenyDuration(options) === "always", "a site block starts on lasting until removed");
assert(
  browserSiteDenyTargetLabel("deny-site", options) === "Every browser action on https://app.example.test",
  "the site target names the origin",
);
assert(
  browserSiteDenyTargetLabel("deny-site-group", options).includes("example.test and its related sites"),
  "the group target names the site group",
);
assert(browserSiteDenyTargetLabel("none", options) === "Only this call", "the plain block names one call");
assert(browserSiteDenyBlockLabel("deny-site") === "Block on this site", "the block button names the site block");
assert(browserSiteDenyBlockLabel("none") === null, "the plain block keeps the scope's own label");

const picked = buildBrowserSiteDenyFields(options, "deny-site", "session", true);
assert(picked.mcp_grant_target === "deny-site", "a site pick submits its native target");
assert(picked.mcp_grant_duration === "session", "a site pick submits its duration");
for (const [label, fields] of [
  ["only this call", buildBrowserSiteDenyFields(options, "none", "always", true)],
  ["a broader block scope", buildBrowserSiteDenyFields(options, "deny-site", "always", false)],
  ["no native offer", buildBrowserSiteDenyFields(null, "deny-site", "always", true)],
  ["an unoffered duration", buildBrowserSiteDenyFields(options, "deny-site", "15m" as unknown as "always", true)],
] as const) {
  assert(Object.keys(fields).length === 0, `${label} submits no site block`);
}
const apexOnly = parseBrowserSiteDeny({ ...request.browser_site_deny, allowed_targets: ["deny-site"] });
if (apexOnly === null) throw new Error("an apex offer still parses");
assert(
  Object.keys(buildBrowserSiteDenyFields(apexOnly, "deny-site-group", "always", true)).length === 0,
  "a group target the offer left out submits nothing",
);

for (const [label, value] of [
  ["no offer", null],
  ["no site", { ...request.browser_site_deny, site: "" }],
  ["no site group", { ...request.browser_site_deny, site_group: " " }],
  ["only unknown targets", { ...request.browser_site_deny, allowed_targets: ["site", "server"] }],
  ["only unknown durations", { ...request.browser_site_deny, allowed_durations: ["15m", "5h"] }],
] as const) {
  assert(parseBrowserSiteDeny(value) === null, `${label} offers no site block`);
}
const mixed = parseBrowserSiteDeny({ ...request.browser_site_deny, allowed_targets: ["deny-site", "site", "deny-site"] });
assert(mixed?.allowed_targets.join(",") === "deny-site", "unknown and repeated targets are dropped");

type DenyProbe = ReturnType<typeof useBrowserSiteDeny>;
function probe(item: GuardApprovalRequest | null, exactCallBlock: boolean): DenyProbe {
  let seen = null as DenyProbe | null;
  function Probe() {
    seen = useBrowserSiteDeny(item, item?.request_id ?? null, exactCallBlock);
    return null;
  }
  renderToStaticMarkup(<Probe />);
  if (seen === null) throw new Error("probe did not render");
  return seen;
}
const untouched = probe(request, true);
assert(untouched.options !== null && untouched.target === "none", "the card starts on blocking only this call");
assert(Object.keys(untouched.fields).length === 0, "an untouched card submits the plain block");
assert(untouched.blockLabel === null, "an untouched card keeps the scope's own block label");
assert(probe(request, false).options === null, "a broader block scope hides the site block");
assert(probe({ ...request, browser_site_deny: null }, true).options === null, "a call without an origin offers none");

const closed = renderToStaticMarkup(
  <BrowserSiteDenyControls
    options={options}
    target="none"
    duration="always"
    onTargetChange={() => undefined}
    onDurationChange={() => undefined}
  />,
);
assert(closed.includes("<details") && !closed.includes('open=""'), "the site block sits closed under More choices");
assert(closed.includes("More choices: block on this site"), "the disclosure names the choice");
assert(closed.includes('type="radio"'), "targets use keyboard-operable native radios");
assert(!closed.includes("How long?"), "the duration waits for a site pick");
assert(closed.includes("min-h-11"), "choices keep 44px touch targets");
const open = renderToStaticMarkup(
  <BrowserSiteDenyControls
    options={options}
    target="deny-site-group"
    duration="session"
    onTargetChange={() => undefined}
    onDurationChange={() => undefined}
  />,
);
assert(open.includes('open=""'), "a picked site block stays visible");
assert(open.includes("How long?") && open.includes("This session") && open.includes("Until I remove it"), "a site pick shows its durations");

console.log("browser-site-deny.test.tsx: all tests passed");
