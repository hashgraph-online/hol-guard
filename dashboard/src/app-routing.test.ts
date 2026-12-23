import {
  parseAppDetail,
  PROTECT_ROUTE,
  refreshStaleScopeContractSelection,
  resolveView,
  shouldFetchArtifactDiff,
  TODAY_EVIDENCE_ROUTE,
  viewTitle,
} from "./app";
import { harnessDisplayName, isDisplayableHarness, normalizeHarnessFilter, normalizeHarnessSlug } from "./approval-center-utils";
import { appSetupTarget, isConnectableAppHarness } from "./apps/harness-setup-target";

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(message);
  }
}

assert(parseAppDetail("/apps/opencode") === "opencode", "valid app route parses harness slug");
assert(parseAppDetail("/apps/claude-code") === "claude-code", "hyphenated app route parses harness slug");
assert(parseAppDetail("/apps/kimi") === "kimi", "kimi app route parses harness slug");
assert(parseAppDetail("/apps/grok") === "grok", "grok app route parses harness slug");
assert(parseAppDetail("/apps/OpenCode") === "opencode", "app route normalizes case");
assert(parseAppDetail("/apps/*") === null, "wildcard app route is rejected");
assert(parseAppDetail("/apps/%2A") === null, "encoded wildcard app route is rejected");
assert(parseAppDetail("/apps/global") === null, "global pseudo-harness route is rejected");
assert(parseAppDetail("/apps/") === null, "empty app route is rejected");
assert(parseAppDetail("/apps/opencode/settings") === null, "nested app route is rejected");
assert(resolveView("/apps/opencode") === "app-detail", "valid app route opens app detail");
assert(resolveView("/workspaces") === "workspaces", "workspace assessments open inside the supply-chain hub");
assert(viewTitle("workspaces") === "Workspaces", "workspace assessments have a page title");
assert(resolveView("/apps/*") === "fleet", "wildcard app route falls back to fleet");
assert(resolveView("/apps/%2A") === "fleet", "encoded wildcard app route falls back to fleet");
assert(resolveView(PROTECT_ROUTE) === "fleet", "/protect resolves to protect workspace view");
assert(resolveView("/about") === "about", "/about resolves to about view");
assert(resolveView("/vault") === "vault", "/vault opens the native secret vault");
assert(viewTitle("vault") === "Vault", "vault view uses Vault title");
assert(resolveView("/cigar") === "cigar", "CIGAR has a dedicated dashboard route");
assert(resolveView("/networks/join") === "clusters", "Earlier Desktop invitations still reach Clusters");
assert(resolveView("/networks-old") !== "clusters", "Only exact path segments are aliases");
assert(resolveView("/clusters") === "clusters", "Clusters route resolves to the alpha workspace");
assert(resolveView("/clusters/new") === "clusters", "Cluster create route resolves to the alpha workspace");
assert(resolveView("/clusters/join") === "clusters", "Cluster join route resolves to the alpha workspace");
assert(resolveView("/clusters/network-123") === "clusters", "Cluster detail route resolves to the alpha workspace");
assert(viewTitle("clusters") === "Clusters", "Clusters has a page title");
assert(viewTitle("cigar") === "CIGAR", "CIGAR keeps its identity in the page title");
assert(TODAY_EVIDENCE_ROUTE === "/evidence?time=today", "daily activity opens Evidence filtered to today");
assert(resolveView("/protection/repair") === "protection-repair", "the repair link opens the one-button repair page");
assert(viewTitle("protection-repair") === "Repair protection", "the repair page title names the action");
assert(resolveView("/extensions/command.git") === "extensions", "canonical extension detail route resolves to extensions view");
assert(resolveView("/extensions/%2Fetc%2Fpasswd") === "extensions", "invalid nested extension route stays inside extensions fail-closed view");
assert(viewTitle("about") === "About", "about view title is About");
assert(viewTitle("extensions") === "Extensions", "extensions view uses Extensions title");
assert(!shouldFetchArtifactDiff("package_request"), "package approvals do not request unsupported artifact diffs");
assert(shouldFetchArtifactDiff("mcp_server"), "configuration approvals continue to request artifact diffs");
assert(!shouldFetchArtifactDiff("future_request"), "unknown approval types do not request unsupported artifact diffs");

const staleRefreshEvents: string[] = [];
await refreshStaleScopeContractSelection({
  requestId: "request-current",
  refreshQueue: async () => {
    staleRefreshEvents.push("queue");
  },
  loadSelectedDetail: async (requestId) => {
    staleRefreshEvents.push(`detail:${requestId}`);
    return { requestId, scopeContractDigest: "current-digest" };
  },
  applySelectedDetail: (detail) => {
    staleRefreshEvents.push(`apply:${detail.scopeContractDigest}`);
  },
});
assert(
  staleRefreshEvents.join(",") === "queue,detail:request-current,apply:current-digest",
  "stale scope recovery reloads and applies the selected request after refreshing the queue",
);

assert(normalizeHarnessSlug(" OpenCode ") === "opencode", "normalizer trims and lowercases app slugs");
assert(normalizeHarnessSlug("*") === null, "normalizer rejects wildcard pseudo-harness");
assert(normalizeHarnessSlug("global") === null, "normalizer rejects global pseudo-harness");
assert(normalizeHarnessSlug("cursor-") === null, "normalizer rejects trailing separators");
assert(
  normalizeHarnessSlug("Ce2b7ac2ccab4fab9902347b033bf25e") === null,
  "normalizer rejects 32-char hex token-like pseudo-harnesses"
);
assert(
  normalizeHarnessSlug("d75ba142-bf53-4f27-aebc-4884278c421a") === null,
  "normalizer rejects UUID token-like pseudo-harnesses"
);
assert(normalizeHarnessFilter("cursor") === "cursor", "filter normalizer keeps valid app harness");
assert(normalizeHarnessFilter("*") === "all", "filter normalizer maps wildcard pseudo-harness to all apps");
assert(normalizeHarnessFilter("Ce2b7ac2ccab4fab9902347b033bf25e") === "all", "filter normalizer maps token-like pseudo-harness to all apps");
assert(isDisplayableHarness("codex"), "real app harness is displayable");
assert(isConnectableAppHarness("codex"), "registered AI app is connectable");
assert(isConnectableAppHarness("pi-agent"), "registered AI app alias is connectable");
assert(isConnectableAppHarness("omp"), "Oh My Pi is a connectable app");
assert(isConnectableAppHarness("muse"), "Muse is a connectable app");
assert(appSetupTarget("muse") === "harness", "Muse evidence routes to AI app setup");
assert(isConnectableAppHarness("qoder"), "Qoder is a connectable app");
assert(isConnectableAppHarness("qoder-cli"), "Qoder CLI alias is a connectable app");
assert(isConnectableAppHarness("qodercli"), "Qoder compact alias is a connectable app");
assert(appSetupTarget("qoder") === "harness", "Qoder evidence routes to AI app setup");
assert(!isConnectableAppHarness("bunx"), "package runner is not sent to AI app setup");
assert(!isConnectableAppHarness("bun"), "Bun package tool is not sent to AI app setup");
assert(!isConnectableAppHarness("npm"), "npm package tool is not sent to AI app setup");
assert(!isConnectableAppHarness("guard-cli"), "Guard's internal source is not sent to AI app setup");
assert(!isConnectableAppHarness("package-firewall"), "package firewall source is not sent to AI app setup");
assert(appSetupTarget("bunx") === "package-firewall", "bunx settings route to package firewall controls");
assert(appSetupTarget("package-firewall") === "package-firewall", "package firewall evidence routes to its controls");
assert(appSetupTarget("guard-cli") === "guard-settings", "Guard CLI evidence routes to Guard settings");
assert(!isDisplayableHarness("*"), "wildcard pseudo-harness is not displayable");
assert(!isDisplayableHarness("Ce2b7ac2ccab4fab9902347b033bf25e"), "token-like pseudo-harness is not displayable");
assert(harnessDisplayName("*") === "All apps", "wildcard pseudo-harness never renders as raw star");
assert(harnessDisplayName("grok") === "Grok", "grok harness displays as Grok");
assert(harnessDisplayName("omp") === "Oh My Pi", "omp harness displays as Oh My Pi");
assert(harnessDisplayName("zcode") === "ZCode", "zcode harness displays as ZCode");
assert(harnessDisplayName("guard-cli") === "Guard CLI", "guard-cli harness displays as Guard CLI");
assert(harnessDisplayName("grok") !== "*", "grok harness never renders as wildcard");
assert(
  harnessDisplayName("Ce2b7ac2ccab4fab9902347b033bf25e") === "Unknown app",
  "token-like pseudo-harness never renders raw"
);
