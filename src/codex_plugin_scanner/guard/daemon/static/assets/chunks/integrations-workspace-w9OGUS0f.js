import { j as jsxRuntimeExports, f8 as fetchBrowserProtectionApi, cG as guardAwareHref, fr as loadCurrentDashboardBuild, fs as isProviderId, ft as DASHBOARD_LOCATION_EVENT, r as reactExports, fu as parseDiscoveryProjection, fv as joinDiscoveryPlacements, fw as ProviderIntegrationApiError, fx as safeHttpsUrl, fy as previewProviderConnect, bV as GuardModalLayer, a4 as SectionLabel, aQ as HiMiniXMark, A as ActionButton, fz as connectProvider, c8 as HiMiniArrowTopRightOnSquare, fA as undoProviderQuiet, fB as sponsoredProviderIds, fC as joinProviderPlacements, fD as fetchProviderDetail, f2 as guardIsUnreachable, eU as fetchDiscoveryPlacements, fE as fetchProviderList, aJ as HiMiniShieldCheck, aa as HiMiniChevronRight, ey as sponsoredCardLabel, cs as HiMiniArrowLeft, fF as HiMiniCheckBadge } from "../guard-dashboard.js";
import { a as EXTENSION_PANEL_CLASS, c as ExtensionsLoadingState, d as ExtensionsLoadError, e as ExtensionsNotFound, u as usePageRead, b as EXTENSION_CHIP_CLASS } from "./protection-workspace-states-DdR-92VQ.js";
const PULSE_SITE_URL = "https://pulse.yanez.ai/?referrer_id=holguard";
const PULSE_LABEL_CLASS = "text-xs font-semibold uppercase tracking-[0.18em] text-slate-500";
const PULSE_INPUT_CLASS = "mt-2 min-h-11 w-full rounded-xl border border-slate-200 bg-white px-3 text-sm text-brand-dark focus:border-brand-blue focus:outline-none focus:ring-2 focus:ring-brand-blue/20";
function pulseCooldownLabel(seconds) {
  if (seconds === 900) return "15 minutes, same kind of action";
  if (seconds === 3600) return "1 hour, same kind of action";
  return "Every action (recommended)";
}
function ErrorNote({ message }) {
  if (message === null) return null;
  return /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", className: "rounded-xl border border-brand-attention/20 bg-brand-attention/[0.04] px-3 py-2 text-xs text-brand-dark", children: message });
}
function Field(props) {
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "block", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: PULSE_LABEL_CLASS, children: props.label }),
    props.children,
    props.hint ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-xs text-slate-500", children: props.hint }) : null
  ] });
}
function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function text(value) {
  return typeof value === "string" && value.trim() !== "" ? value : null;
}
function whole(value) {
  return typeof value === "number" && Number.isSafeInteger(value) ? value : null;
}
const OUTCOMES = ["held", "allowed", "blocked", "expired"];
function normalizeHolds(payload) {
  if (!isRecord(payload) || !Array.isArray(payload.holds)) return [];
  return payload.holds.flatMap((row) => {
    if (!isRecord(row)) return [];
    const requestId = text(row.request_id);
    if (requestId === null) return [];
    return [
      {
        requestId,
        harness: text(row.harness) ?? "an agent",
        intent: text(row.intent),
        why: text(row.why) ?? "Guard kept no reason for this step.",
        heldAt: text(row.held_at),
        outcome: OUTCOMES.find((outcome) => outcome === row.outcome) ?? "held",
        report: isRecord(row.report) ? row.report : null
      }
    ];
  });
}
function normalizeHistory(payload) {
  if (!isRecord(payload) || !Array.isArray(payload.sessions)) return null;
  const rows2 = payload.sessions.flatMap((row) => {
    if (!isRecord(row)) return [];
    const session = text(row.session);
    const harness = text(row.harness);
    const summary = text(row.summary);
    const firstUnix = whole(row.first_unix);
    const lastUnix = whole(row.last_unix);
    if (session === null || harness === null || summary === null || firstUnix === null || lastUnix === null) return [];
    const steps = (Array.isArray(row.steps) ? row.steps : []).flatMap((entry) => {
      const step = isRecord(entry) ? text(entry.step) : null;
      const times = isRecord(entry) ? whole(entry.times) : null;
      return step === null || times === null || times < 1 ? [] : [{ step, site: text(entry.site), times }];
    });
    return [{ session, harness, browser: text(row.browser) ?? "unknown", provider: text(row.provider), firstUnix, lastUnix, summary, steps }];
  });
  return { rows: rows2, older: Math.max(0, whole(payload.older_sessions) ?? 0) };
}
const STATES$2 = ["protected", "ready", "not_protected", "off"];
function routeRow(row) {
  const state = isRecord(row) ? STATES$2.find((candidate) => candidate === row.state) : void 0;
  const harness = isRecord(row) ? text(row.harness) : null;
  const driver = isRecord(row) ? text(row.driver) : null;
  if (!isRecord(row) || state === void 0 || harness === null || driver === null) {
    throw new BrowserProtectionApiError("browser_answer_invalid", 200);
  }
  const label = isRecord(row.fix) ? text(row.fix.label) : null;
  return {
    harness,
    harnessName: text(row.harness_name) ?? harness,
    driver,
    driverName: text(row.driver_name) ?? driver,
    state,
    reason: text(row.reason),
    fix: label === null || !isRecord(row.fix) ? null : { label, command: text(row.fix.command) },
    lastAnsweredUnix: whole(row.last_answered_unix),
    version: text(row.version)
  };
}
function normalizeBrowserRoutes(payload) {
  const headline = isRecord(payload) ? text(payload.headline) : null;
  const state = isRecord(payload) ? text(payload.state) : null;
  if (!isRecord(payload) || headline === null || state === null || !Array.isArray(payload.routes)) {
    throw new BrowserProtectionApiError("browser_answer_invalid", 200);
  }
  return { state, headline, routes: payload.routes.map(routeRow) };
}
const day = (unix) => new Date(unix * 1e3).toISOString().slice(0, 10);
function routeStateLabel(row) {
  switch (row.state) {
    case "protected":
      return row.lastAnsweredUnix === null ? "Protected" : `Protected, last checked a step on ${day(row.lastAnsweredUnix)}`;
    case "ready":
      return row.lastAnsweredUnix === null ? "Ready, no browser step seen yet" : `Set up, not checked since. Last checked a step on ${day(row.lastAnsweredUnix)}`;
    case "not_protected":
      return "Not protected";
    case "off":
      return "Off by your choice";
  }
}
function lastAnswered(row) {
  if (row.lastAnsweredUnix === null) return "no step yet";
  return `${new Date(row.lastAnsweredUnix * 1e3).toISOString().slice(0, 16).replace("T", " ")} UTC`;
}
function withRouteStatus(summary, read) {
  if (read === null) return summary;
  if ("error" in read) {
    return {
      ...summary,
      tone: "review",
      badge: "Status not known",
      title: "Guard could not read its browser status.",
      detail: "Reload to try again. If it stays, run hol-guard doctor."
    };
  }
  if (read.status.state === "off") {
    return {
      ...summary,
      tone: "review",
      badge: "Off by your choice",
      title: read.status.headline,
      detail: "Guard does not stop browser steps in these AI tools. Browsers your AI tools use shows which ones."
    };
  }
  if (read.status.state === "none") {
    return summary.tone === "clear" ? { ...summary, title: read.status.headline, detail: "Guard checks browser steps once an AI tool with a browser is set up." } : summary;
  }
  if (read.status.state === "on") {
    const answered = read.status.routes.some((row) => row.state === "protected" && row.lastAnsweredUnix !== null);
    return answered && summary.tone === "clear" ? { ...summary, title: read.status.headline } : summary;
  }
  if (read.status.state === "ready") {
    return summary.tone === "clear" ? { ...summary, title: read.status.headline, detail: "Browsers your AI tools use shows when Guard last checked a step in each one." } : summary;
  }
  if (read.status.state !== "attention" && read.status.state !== "stopped") return summary;
  return {
    ...summary,
    tone: "review",
    badge: "Needs a step from you",
    title: read.status.headline,
    detail: read.status.routes.length === 0 ? "Run hol-guard doctor to find out why." : "See which browser it is and what to do under Browsers your AI tools use."
  };
}
const STATES$1 = ["on", "off", "not_available"];
function normalizeConnections(payload) {
  if (!isRecord(payload) || !Array.isArray(payload.connections)) {
    throw new BrowserProtectionApiError("browser_answer_invalid", 200);
  }
  return payload.connections.flatMap((row) => {
    if (!isRecord(row)) return [];
    const driver = text(row.driver);
    const harness = text(row.harness);
    if (driver === null || harness === null) return [];
    const harnessLabel = text(row.harness_label) ?? harness;
    if (row.action === "unreadable") {
      return [{ driver, harness, harnessLabel, settingsPath: null, protection: "unknown", reason: "" }];
    }
    if (!isRecord(row.protocol_protection)) return [];
    const { state, reason } = row.protocol_protection;
    const protection = STATES$1.find((candidate) => candidate === state);
    if (protection === void 0) return [];
    return [{
      driver,
      harness,
      harnessLabel,
      settingsPath: text(row.settings_path),
      protection,
      otherBrowser: row.protocol_protection.missing_for === "browser",
      reason: text(reason) ?? ""
    }];
  });
}
const DRIVER_NAMES = {
  "browser.playwright-mcp": "Playwright MCP",
  "browser.chrome-devtools-mcp": "Chrome DevTools MCP"
};
function connectionDriverName(driver) {
  return DRIVER_NAMES[driver] ?? driver;
}
function protectionLabel(state, otherBrowser = false) {
  if (state === "on") return "Protocol protection: on";
  if (state === "off") return "Protocol protection: off";
  return otherBrowser ? "Protocol protection: not available for this browser" : "Protocol protection: not available";
}
const DRIVER = /^browser\.[a-z0-9-]{1,64}$/;
const TOOL = /^[A-Za-z0-9_.-]{1,64}$/;
function normalizeUnlistedTools(payload) {
  if (!isRecord(payload) || !Array.isArray(payload.tools)) return [];
  return payload.tools.flatMap((row) => {
    if (!isRecord(row)) return [];
    const { driver, tool, asks } = row;
    if (typeof driver !== "string" || driver.trim() !== driver || !DRIVER.test(driver)) return [];
    if (typeof tool !== "string" || tool.trim() !== tool || !TOOL.test(tool)) return [];
    if (typeof asks !== "number" || !Number.isSafeInteger(asks) || asks < 1 || asks > 1e3) return [];
    return [{ driver, tool, asks }];
  });
}
function normalizeUnlistedSample(payload) {
  if (!isRecord(payload) || typeof payload.partial !== "boolean" || !Array.isArray(payload.tools) || payload.tools.length > 64) return null;
  const sampled = payload.sampled;
  if (typeof sampled !== "number" || !Number.isSafeInteger(sampled) || sampled < 0 || sampled > 1e3) return null;
  const tools = normalizeUnlistedTools(payload);
  if (tools.length !== payload.tools.length || tools.reduce((sum, row) => sum + row.asks, 0) > sampled) return null;
  if (new Set(tools.map((row) => `${row.driver}:${row.tool}`)).size !== tools.length) return null;
  return { tools, partial: payload.partial };
}
function unlistedToolsReport(rows2, includeNames = false, partial = false) {
  const byProfile = /* @__PURE__ */ new Map();
  for (const row of rows2) byProfile.set(row.driver, (byProfile.get(row.driver) ?? 0) + row.asks);
  const lines = includeNames ? rows2.map((row) => `- ${row.driver}: ${row.tool} (${row.asks} approval ${row.asks === 1 ? "request" : "requests"})`) : [...byProfile].map(([driver, count]) => `- ${driver}: ${count} approval ${count === 1 ? "request" : "requests"}`);
  return ["Unlisted tool identities in recent HOL Guard approvals", "Profile alias matches, not verified driver provenance.", ...partial ? ["Partial sample."] : [], "", ...lines].join("\n");
}
function normalizePasswords(payload) {
  if (!isRecord(payload) || !Array.isArray(payload.secrets)) return null;
  return payload.secrets.flatMap((row) => {
    if (!isRecord(row)) return [];
    const name = text(row.name);
    const site = text(row.site);
    const placeholder = text(row.placeholder);
    if (name === null || site === null || placeholder === null) return [];
    return [{ name, site, placeholder, signIn: row.sign_in === true, approved: row.approved === true }];
  });
}
function suggestedName(site) {
  const host = site.trim().toLowerCase().replace(/^[a-z]+:\/\//, "").split(/[/:?#]/)[0] ?? "";
  const labels = host.split(".").filter((label) => label !== "" && label !== "www");
  return (labels[0] ?? "").replace(/[^a-z0-9_-]/g, "").replace(/^[-_]+/, "").slice(0, 40);
}
function passwordUse(saved) {
  if (saved.signIn) return "Agents may sign in here without asking";
  return saved.approved ? "You allowed agents to use it here" : "Guard asks before the first use";
}
class BrowserProtectionApiError extends Error {
  code;
  status;
  constructor(code, status) {
    super(code);
    this.name = "BrowserProtectionApiError";
    this.code = code;
    this.status = status;
  }
}
const PROFILE_MODES = ["isolated", "dedicated", "remote-debugging", "shared", "unknown"];
function rows(payload, key, read) {
  if (!isRecord(payload) || !Array.isArray(payload[key])) {
    throw new BrowserProtectionApiError("browser_answer_invalid", 200);
  }
  return payload[key].flatMap((row) => {
    const parsed = isRecord(row) ? read(row) : null;
    return parsed === null ? [] : [parsed];
  });
}
function normalizeSessions(payload) {
  return rows(payload, "sessions", (row) => {
    const sessionDigest = text(row.session_digest);
    const harness = text(row.harness);
    const firstSeenUnix = whole(row.first_seen_unix);
    const lastSeenUnix = whole(row.last_seen_unix);
    if (sessionDigest === null || harness === null || firstSeenUnix === null || lastSeenUnix === null) return null;
    const mode = PROFILE_MODES.find((candidate) => candidate === row.profile_mode) ?? "unknown";
    const ports = Array.isArray(row.debugging_ports) ? row.debugging_ports.flatMap((port) => whole(port) === null ? [] : [port]) : [];
    return {
      sessionDigest,
      harness,
      driverIdentityHash: text(row.driver_identity_hash) ?? "",
      profileMode: mode,
      sharedProfile: row.shared_profile === true || mode === "shared" || mode === "remote-debugging",
      currentOrigin: text(row.current_origin),
      debuggingPorts: ports,
      firstSeenUnix,
      lastSeenUnix
    };
  });
}
function normalizeGrants(payload) {
  return rows(payload, "grants", (row) => {
    const decisionId = whole(row.decision_id);
    const harness = text(row.harness);
    const target = text(row.target);
    if (decisionId === null || harness === null || target === null) return null;
    const remaining = whole(row.remaining_seconds);
    return {
      decisionId,
      harness,
      target,
      site: text(row.site),
      category: text(row.category),
      driverIdentityHash: text(row.driver_identity_hash),
      serverIdentityHash: text(row.server_identity_hash),
      expiresAt: text(row.expires_at),
      remainingSeconds: remaining === null ? null : Math.max(0, remaining),
      lastUsedUnix: whole(row.last_used_unix),
      staleDays: row.unused === true ? whole(row.unused_days) : null
    };
  });
}
function normalizeSites(payload) {
  return rows(payload, "sites", (row) => {
    const decisionId = whole(row.decision_id);
    const harness = text(row.harness);
    const target = text(row.target);
    const decision = row.decision === "allow" || row.decision === "block" ? row.decision : null;
    if (decisionId === null || harness === null || target === null || decision === null) return null;
    return {
      decisionId,
      harness,
      target,
      decision,
      site: text(row.site),
      siteGroup: text(row.site_group),
      category: text(row.category),
      verb: text(row.verb),
      profileMode: text(row.profile_mode),
      driverIdentityHash: text(row.driver_identity_hash),
      expiresAt: text(row.expires_at)
    };
  });
}
function normalizeDrivers(payload) {
  return rows(payload, "drivers", (row) => {
    const id = text(row.id);
    const name = text(row.name);
    if (id === null || name === null) return null;
    return {
      id,
      name,
      publisherName: text(row.publisher_name) ?? "",
      publisherVerified: row.publisher_verified === true,
      trustClass: text(row.trust_class) ?? "unprofiled",
      profileModeDefault: text(row.profile_mode_default) ?? "unknown",
      toolCount: Math.max(0, whole(row.tool_count) ?? 0),
      profileDigest: text(row.profile_digest)
    };
  });
}
function normalizePromptCounts(payload) {
  if (!isRecord(payload) || !Array.isArray(payload.prompt_counts)) return [];
  return rows(payload, "prompt_counts", (row) => {
    const site = text(row.site);
    const raised = whole(row.raised);
    if (site === null || raised === null || raised < 1) return null;
    return {
      site,
      raised,
      allowed: Math.max(0, whole(row.allowed) ?? 0),
      denied: Math.max(0, whole(row.denied) ?? 0),
      expired: Math.max(0, whole(row.expired) ?? 0),
      suggestSiteGrant: row.suggest_site_grant === true
    };
  });
}
function normalizeExpiredAsks(payload) {
  if (!isRecord(payload) || !Array.isArray(payload.asks)) return [];
  return rows(payload, "asks", (row) => {
    const requestId = text(row.request_id);
    const intent = text(row.intent);
    if (requestId === null || intent === null) return null;
    return {
      requestId,
      harness: text(row.harness) ?? "an agent",
      intent,
      site: text(row.site),
      expiredAt: text(row.expired_at),
      canAskAgain: row.can_ask_again === true
    };
  });
}
function codeOf(error) {
  return error instanceof BrowserProtectionApiError ? error.code : "browser_request_failed";
}
async function readJson(response) {
  const payload = await response.json().catch(() => null);
  if (!response.ok) {
    const code = isRecord(payload) && typeof payload.error === "string" ? payload.error : "browser_request_failed";
    throw new BrowserProtectionApiError(code, response.status);
  }
  return payload;
}
async function get(path, signal) {
  return readJson(await fetchBrowserProtectionApi(path, { signal }));
}
async function post(path, body) {
  const response = await fetchBrowserProtectionApi(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  const payload = await readJson(response);
  if (!isRecord(payload)) throw new BrowserProtectionApiError("browser_answer_invalid", response.status);
  return payload;
}
async function getOptional(path, signal) {
  try {
    const payload = await get(path, signal);
    signal?.throwIfAborted();
    return { present: true, payload, error: null };
  } catch (failure) {
    signal?.throwIfAborted();
    if (failure instanceof BrowserProtectionApiError && failure.status === 404) {
      return { present: false, payload: null, error: null };
    }
    return { present: false, payload: null, error: failure instanceof BrowserProtectionApiError ? failure.code : "browser_request_failed" };
  }
}
async function getConnections(signal) {
  const { present, payload, error } = await getOptional("/v1/browser/drivers/connections", signal);
  if (!present) return { connections: [], connectionsError: error };
  try {
    return { connections: normalizeConnections(payload), connectionsError: null };
  } catch {
    return { connections: [], connectionsError: "browser_answer_invalid" };
  }
}
async function getRoutes(signal) {
  const { present, payload, error } = await getOptional("/v1/browser/routes", signal);
  if (!present) return error === null ? null : { error };
  try {
    return { status: normalizeBrowserRoutes(payload) };
  } catch {
    return { error: "browser_answer_invalid" };
  }
}
function unlistedStatus(answer, sample) {
  if (answer.error || answer.present && !sample) return "unavailable";
  if (sample?.partial) return "partial";
  return void 0;
}
function recentSessions(answer) {
  if (!answer.present) return { history: null, historyError: answer.error };
  const history = normalizeHistory(answer.payload);
  return { history, historyError: history === null ? "browser_answer_invalid" : null };
}
function savedPasswords(answer) {
  if (!answer.present) return { passwords: null, passwordsError: answer.error };
  const passwords = normalizePasswords(answer.payload);
  return { passwords, passwordsError: passwords === null ? "browser_answer_invalid" : null };
}
async function fetchBrowserArea(signal) {
  const [sessions, grants, sites, drivers, expiredAsks, connected, unlisted, history, routes, holds, passwords] = await Promise.all([
    get("/v1/browser/sessions", signal),
    get("/v1/browser/grants", signal),
    get("/v1/browser/sites", signal),
    get("/v1/browser/drivers", signal),
    getOptional("/v1/browser/asks/expired", signal),
    getConnections(signal),
    getOptional("/v1/browser/drivers/unlisted", signal),
    getOptional("/v1/browser/history", signal),
    getRoutes(signal),
    getOptional("/v1/browser/holds", signal),
    getOptional("/v1/browser/secrets", signal)
  ]);
  const sample = unlisted.present ? normalizeUnlistedSample(unlisted.payload) : null;
  return {
    routes,
    sessions: normalizeSessions(sessions),
    grants: normalizeGrants(grants),
    sites: normalizeSites(sites),
    drivers: normalizeDrivers(drivers),
    promptCounts: normalizePromptCounts(sites),
    holds: normalizeHolds(holds.payload),
    holdsError: holds.error,
    ...savedPasswords(passwords),
    expiredAsks: normalizeExpiredAsks(expiredAsks.payload),
    expiredAsksError: expiredAsks.error,
    ...connected,
    ...recentSessions(history),
    unlistedTools: sample?.tools ?? [],
    unlistedStatus: unlistedStatus(unlisted, sample)
  };
}
async function reportHold(requestId) {
  await post("/v1/browser/holds/wrong", { request_id: requestId });
}
async function savePassword(wanted) {
  await post("/v1/browser/secrets", { name: wanted.name, site: wanted.site, password: wanted.password, sign_in: wanted.signIn });
}
async function removePassword(name) {
  await post("/v1/browser/secrets/remove", { name });
}
async function askAgain(requestId) {
  await post("/v1/browser/asks/again", { request_id: requestId });
}
async function fetchBrowserDrivers() {
  return normalizeDrivers(await get("/v1/browser/drivers"));
}
function challengeOf(payload) {
  return text(payload.challenge);
}
async function previewRevoke(decisionId) {
  const payload = await post("/v1/browser/grants/revoke/preview", { decision_id: decisionId });
  const grant = isRecord(payload.grant) ? payload.grant : {};
  return {
    kind: "revoke",
    subject: text(grant.site) ?? text(grant.target) ?? `grant ${decisionId}`,
    settled: false,
    rowCount: 1,
    challenge: challengeOf(payload),
    body: { decision_id: decisionId }
  };
}
async function previewForget(site) {
  const payload = await post("/v1/browser/sites/forget/preview", { site });
  return {
    kind: "forget",
    subject: text(payload.site) ?? site,
    settled: payload.nothing_remembered === true,
    rowCount: Array.isArray(payload.rows) ? payload.rows.length : 0,
    challenge: challengeOf(payload),
    body: { site }
  };
}
async function previewBlock(site) {
  const payload = await post("/v1/browser/sites/block/preview", { site });
  return {
    kind: "block",
    subject: text(payload.site) ?? site,
    settled: payload.already_blocked === true,
    rowCount: 1,
    challenge: challengeOf(payload),
    body: { site }
  };
}
function previewHistory() {
  return { kind: "history", subject: "the recent sessions", settled: false, rowCount: 0, challenge: null, body: {} };
}
async function previewDevice() {
  const payload = await post("/v1/browser/forget-device/preview", {});
  return {
    kind: "device",
    subject: "this device",
    settled: false,
    rowCount: whole(payload.grants) ?? 0,
    challenge: challengeOf(payload),
    body: {}
  };
}
const APPLY_PATHS = {
  revoke: "/v1/browser/grants/revoke",
  forget: "/v1/browser/sites/forget",
  block: "/v1/browser/sites/block",
  history: "/v1/browser/history/forget",
  device: "/v1/browser/forget-device"
};
async function applyBrowserChange(preview) {
  if (preview.kind === "history") return post(APPLY_PATHS.history, {});
  if (preview.settled || preview.challenge === null) {
    throw new BrowserProtectionApiError("browser_nothing_to_change", 400);
  }
  return post(APPLY_PATHS[preview.kind], { ...preview.body, proof: preview.challenge });
}
const BROWSER_AREA_HREF = "/extensions/browser";
const BROWSER_SETTINGS_HREF = "/settings?section=browser";
const BROWSER_AREA_DENSITIES = ["simple", "advanced", "developer"];
function densityLabel(density) {
  return { simple: "Simple", advanced: "Advanced", developer: "Developer" }[density];
}
function isBrowserAreaPath(pathname) {
  const path = pathname.endsWith("/") ? pathname.slice(0, -1) : pathname;
  return path === BROWSER_AREA_HREF;
}
function profileModeLabel(mode) {
  switch (mode) {
    case "isolated":
      return "Isolated profile";
    case "dedicated":
      return "Dedicated profile";
    case "shared":
      return "Your everyday profile";
    case "remote-debugging":
      return "Remote debugging";
    default:
      return "Profile not known";
  }
}
function profileModeDetail(mode) {
  switch (mode) {
    case "isolated":
      return "A throwaway profile. Your signed-in sites and saved data are out of reach.";
    case "dedicated":
      return "A separate profile kept for the agent. Your everyday sign-ins are out of reach.";
    case "shared":
      return "Your signed-in sites and saved data are reachable, so Guard asks more often.";
    case "remote-debugging":
      return "The agent drives an open browser through its debugging port, with that browser's sign-ins.";
    default:
      return "Guard could not tell which profile the browser uses, so it treats it as your everyday one.";
  }
}
const TARGET_LABELS = {
  exact: "This exact call",
  category: "One kind of call from one server",
  server: "Routine calls from one server",
  site: "Routine actions on one site",
  "site-group": "Routine actions on a site and its related sites",
  "site-category": "One kind of action on one site",
  "session-site": "One site, this browser session only",
  "own-browser-session": "Your own browser, this agent session only",
  "own-browser": "Your own browser, until you remove it",
  "session-site-read": "Opening and reading one site, this browser session only",
  "session-site-delegate": "Handing work on one site to the tool's own agent, this browser session only",
  "site-verb": "One action on one site",
  "deny-site": "Blocked on one site",
  "deny-site-group": "Blocked on a site and its related sites"
};
function targetLabel(target) {
  return TARGET_LABELS[target] ?? target;
}
function remainingLabel(seconds) {
  if (seconds === null) return "Until you remove it";
  if (seconds < 60) return "Less than a minute left";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min left`;
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  return rest === 0 ? `${hours} h left` : `${hours} h ${rest} min left`;
}
function siteKey(row) {
  return row.site ?? row.siteGroup;
}
function grouped(rows2) {
  const bySite = /* @__PURE__ */ new Map();
  for (const row of rows2) {
    const key = siteKey(row);
    if (key === null) continue;
    bySite.set(key, [...bySite.get(key) ?? [], row]);
  }
  return [...bySite.entries()].map(([site, entries]) => ({ site, rows: entries })).sort((left, right) => left.site.localeCompare(right.site));
}
function originHost(origin) {
  try {
    return new URL(origin).hostname.toLowerCase();
  } catch {
    return null;
  }
}
function underGroup(origin, groups) {
  const host = originHost(origin);
  if (host === null) return false;
  return groups.some((group) => {
    const name = group.toLowerCase();
    return host === name || host.endsWith(`.${name}`);
  });
}
function siteSections(data) {
  const blockRows = data.sites.filter((row) => row.decision === "block");
  const blocked = grouped(blockRows);
  const blockedSites = new Set(blocked.map((entry) => entry.site));
  const blockedGroups = blockRows.flatMap((row) => row.site === null && row.siteGroup !== null ? [row.siteGroup] : []);
  const allowed = grouped(data.sites.filter((row) => row.decision === "allow")).filter((entry) => !blockedSites.has(entry.site));
  const granted = data.grants.flatMap((grant) => grant.site === null ? [] : [grant.site]);
  const settled = /* @__PURE__ */ new Set([...blockedSites, ...allowed.map((entry) => entry.site), ...granted]);
  const ask = [...new Set(data.sessions.flatMap((session) => session.currentOrigin === null ? [] : [session.currentOrigin]))].filter((origin) => !settled.has(origin) && !underGroup(origin, blockedGroups)).sort();
  const hidden = (decision) => data.sites.filter((row) => row.decision === decision && siteKey(row) === null).length;
  return { allowed, ask, blocked, hiddenAllowed: hidden("allow"), hiddenBlocked: hidden("block") };
}
function hiddenSitesNote(count, decision) {
  if (count === 0) return null;
  const noun = decision === "allow" ? "allow" : "block";
  const choices = count === 1 ? `1 remembered ${noun} is` : `${count} remembered ${noun}s are`;
  return `${choices} for a site no session has open, so Guard cannot name it here. Guard still applies ${count === 1 ? "it" : "them"}.`;
}
function promptCountText(count) {
  const times = count.raised === 1 ? "once" : `${count.raised} times`;
  const asked = `Guard asked ${times} on this site. You allowed ${count.allowed} and denied ${count.denied}.`;
  if (count.expired === 0) return asked;
  return `${asked} ${count.expired === 1 ? "1 card" : `${count.expired} cards`} expired with no answer.`;
}
const SITE_GRANT_SUGGESTION = "You allowed every ask here. To stop them, choose Allow on this site the next time a card asks.";
function siteRowLabel(row) {
  const what = row.verb ?? row.category;
  const base = targetLabel(row.target);
  return what === null ? base : `${base}: ${what}`;
}
function sessionHeadline(session) {
  return session.currentOrigin === null ? `${session.harness}, no page open yet` : `${session.harness} on ${session.currentOrigin}`;
}
function shortHash(value) {
  if (value === null || value === "") return "none";
  return value.length > 16 ? `${value.slice(0, 16)}…` : value;
}
function previewQuestion(preview) {
  switch (preview.kind) {
    case "revoke":
      return `Revoke the grant for ${preview.subject}? Guard asks again the next time.`;
    case "forget":
      return `Forget ${preview.subject}? This removes ${preview.rowCount} remembered ${preview.rowCount === 1 ? "choice" : "choices"} and any grant there.`;
    case "block":
      return `Block ${preview.subject} for every agent and driver until you forget it?`;
    case "history":
      return "Forget the recent sessions? Your grants and blocked sites stay.";
    case "device":
      return `Forget this device? This removes ${plural$1(preview.rowCount, "live grant", "live grants")}, the recent sessions, and every connected browser provider with its key.`;
  }
}
function settledMessage(preview) {
  return preview.kind === "block" ? `${preview.subject} is already blocked.` : `Guard remembers nothing for ${preview.subject}.`;
}
const ERROR_COPY = {
  browser_secret_exists: "That name is already saved. Choose another name, or remove the saved one first.",
  browser_secret_name_invalid: "Use small letters, digits, - and _ in the name.",
  browser_secret_not_found: "It is no longer saved. Reload the page.",
  browser_secret_site_invalid: "Enter one site, such as shop.example.com.",
  browser_secret_value_invalid: "A password needs 8 to 1,024 characters on one line.",
  browser_secrets_full: "Too many passwords are saved. Remove one first.",
  browser_secrets_unreadable: "Guard could not read the list of saved passwords.",
  browser_proof_invalid: "That confirmation expired or was already used. Try again.",
  browser_grant_not_found: "That grant has already ended.",
  browser_store_unavailable: "Guard could not read its browser records. Try again in a moment.",
  browser_site_group_not_registrable: "Name the site group by its registrable domain, for example example.test.",
  invalid_request: "Guard could not read that site. Use a full origin such as https://shop.example.test.",
  browser_session_not_found: "That session is no longer listed. It may have ended.",
  browser_session_already_stopped: "That session is already stopped.",
  browser_sign_in_offer_not_found: "That sign-in was already answered, or its browser closed.",
  browser_signed_in_site_not_found: "Guard no longer keeps that sign-in.",
  browser_signed_in_unreadable: "Guard could not read the list of signed-in sites.",
  browser_signed_in_unwritable: "Guard could not change the list of signed-in sites.",
  browser_turn_not_found: "Your turn in that browser is already over.",
  browser_ask_not_found: "That card is no longer waiting. It was answered or asked again already.",
  browser_ask_already_asked_again: "Guard already asked again once. Ask the agent to try the action again."
};
const INTENT_LABEL = {
  "browser.navigation": "Open a page",
  "browser.interact": "Click or type on a page",
  "browser.inspect": "Read a page",
  "browser.transfer": "Download or upload a file",
  "browser.privileged": "Run a privileged browser action"
};
function intentLabel(intent) {
  return INTENT_LABEL[intent] ?? intent;
}
function browserErrorMessage(code) {
  return ERROR_COPY[code] ?? "Guard could not finish that. Try again.";
}
function plural$1(count, one, many) {
  return `${count} ${count === 1 ? one : many}`;
}
function browserHeroSummary(data) {
  const sections = siteSections(data);
  const exposed = data.sessions.filter((session) => session.sharedProfile || session.profileMode === "unknown");
  const hiddenChoices = sections.hiddenAllowed + sections.hiddenBlocked;
  const facts = [
    plural$1(data.sessions.length, "live session", "live sessions"),
    plural$1(data.grants.length, "live grant", "live grants"),
    plural$1(sections.allowed.length, "site allowed", "sites allowed"),
    plural$1(sections.blocked.length, "site blocked", "sites blocked"),
    // Rows count choices, not sites: one unopened site can hold several remembered rows.
    ...hiddenChoices > 0 ? [plural$1(hiddenChoices, "choice for an unopened site", "choices for unopened sites")] : []
  ];
  const confirmed = exposed.filter((session) => session.sharedProfile);
  if (confirmed.length === 0 && exposed.length > 0) {
    return {
      tone: "review",
      badge: "Profile not known",
      title: exposed.length === 1 ? "Guard cannot tell which profile an agent uses." : `Guard cannot tell which profile ${exposed.length} agents use.`,
      detail: "If it is your everyday profile, the agent could reach your sign-ins and saved data, so Guard asks before sensitive actions.",
      facts,
      liveLabel: "Browser sessions"
    };
  }
  if (exposed.length > 0) {
    return {
      tone: "review",
      badge: "Everyday profile in reach",
      title: exposed.length === 1 ? "An agent can reach your signed-in sites." : `${exposed.length} agents may reach your signed-in sites.`,
      detail: "Their browser profile holds your sign-ins and saved data, so Guard asks more often before sensitive actions.",
      facts,
      liveLabel: "Browser sessions"
    };
  }
  if (data.sessions.length > 0) {
    return {
      tone: "clear",
      badge: "Separate profiles",
      title: "Agents browse apart from your sign-ins.",
      detail: "Every live session uses its own profile, so your signed-in sites and saved data are out of reach.",
      facts,
      liveLabel: "Browser sessions"
    };
  }
  return {
    tone: "clear",
    badge: "Ready",
    title: "No agent is driving a browser.",
    detail: "Guard asks before a sensitive action on any site you have not allowed.",
    facts,
    liveLabel: "Browser protection"
  };
}
const TILE_TONE = {
  brand: "bg-brand-blue/10 text-brand-blue",
  safe: "bg-brand-green-bg text-brand-green-text",
  attention: "bg-brand-attention-bg text-brand-attention-text",
  neutral: "bg-slate-100 text-brand-dark/70"
};
function IconTile(props) {
  const Icon = props.icon;
  const size = props.small ? "size-8" : "size-10";
  return /* @__PURE__ */ jsxRuntimeExports.jsx("span", { "aria-hidden": "true", className: `grid ${size} shrink-0 place-items-center rounded-lg ${TILE_TONE[props.tone ?? "brand"]}`, children: /* @__PURE__ */ jsxRuntimeExports.jsx(Icon, { className: props.small ? "size-4" : "size-5", "aria-hidden": "true" }) });
}
const ACTION = "inline-flex min-h-11 shrink-0 items-center justify-center gap-1.5 rounded-lg border border-brand-dark/15 bg-white px-4 text-sm font-semibold text-brand-dark transition-colors hover:bg-slate-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40 disabled:cursor-not-allowed disabled:opacity-60";
function Section(props) {
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { "aria-labelledby": props.id, className: "border-t border-brand-dark/10 pt-8", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start gap-3", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(IconTile, { icon: props.icon }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("h2", { id: props.id, className: "flex items-center gap-2 text-lg font-semibold tracking-tight text-brand-dark", children: [
          props.title,
          props.count === void 0 ? null : /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "rounded-full bg-slate-100 px-2 py-0.5 text-xs font-semibold tabular-nums text-brand-dark/70", children: props.count })
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-0.5 max-w-[68ch] text-sm text-brand-dark/70", children: props.summary })
      ] })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "mt-5", children: props.children })
  ] });
}
function Group(props) {
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-6 first:mt-0", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("h3", { className: "mb-1 flex items-center gap-2 text-sm font-semibold text-brand-dark", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(IconTile, { icon: props.icon, tone: props.tone, small: true }),
      props.title,
      /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "text-xs font-medium tabular-nums text-brand-dark/60", children: props.count })
    ] }),
    props.children
  ] });
}
function Empty(props) {
  const Icon = props.icon;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "flex items-center gap-2 border-t border-brand-dark/10 py-4 text-sm text-brand-dark/70", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(Icon, { className: "size-4 shrink-0 text-brand-dark/60", "aria-hidden": "true" }),
    props.children
  ] });
}
function RowList(props) {
  return /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { className: "border-t border-brand-dark/10", children: props.children });
}
function Row(props) {
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { className: "flex flex-wrap items-center gap-x-4 gap-y-3 border-b border-brand-dark/10 py-4", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(IconTile, { icon: props.icon, tone: props.tone ?? "neutral", small: true }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "min-w-0 flex-1 basis-56", children: props.children }),
    props.action
  ] });
}
function Identifier(props) {
  return /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "break-all font-mono text-sm font-medium text-brand-dark", children: props.children });
}
function Details(props) {
  const lines = props.density === "simple" ? [] : [...props.advanced, ...props.density === "developer" ? props.developer : []];
  if (lines.length === 0) return null;
  return /* @__PURE__ */ jsxRuntimeExports.jsx("dl", { className: "mt-2 grid grid-cols-1 gap-x-4 gap-y-1 text-xs text-brand-dark/70 sm:grid-cols-[max-content_1fr]", children: lines.map(([term, value]) => /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "contents", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("dt", { className: "font-medium", children: term }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("dd", { className: "break-all font-mono", children: value })
  ] }, term)) });
}
function pushExtensionHistory(href) {
  const target = guardAwareHref(href);
  if (loadCurrentDashboardBuild(target)) return;
  window.history.pushState({}, "", target);
}
function replaceExtensionHistory(href) {
  window.history.replaceState({}, "", guardAwareHref(href));
}
const INTEGRATIONS_HREF = "/extensions/integrations";
function parseIntegrationsRoute(pathname) {
  const path = pathname.endsWith("/") ? pathname.slice(0, -1) : pathname;
  if (path === INTEGRATIONS_HREF) return { kind: "integrations" };
  if (!path.startsWith("/extensions/provider.")) return null;
  let providerId;
  try {
    providerId = decodeURIComponent(path.slice("/extensions/".length)).trim().toLowerCase();
  } catch {
    return null;
  }
  return isProviderId(providerId) ? { kind: "provider", providerId } : null;
}
function providerHref(providerId) {
  return `/extensions/${providerId}`;
}
function navigateExtensions(href) {
  pushExtensionHistory(href);
  window.dispatchEvent(new PopStateEvent("popstate"));
}
function followExtensionsLink(event, href) {
  if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  navigateExtensions(href);
}
function redirectToBrowserSettings() {
  replaceExtensionHistory(BROWSER_SETTINGS_HREF);
  window.dispatchEvent(new Event(DASHBOARD_LOCATION_EVENT));
}
const DISCOVERY_REFRESH_MS = 1e4;
function useDiscoveryFeed(active, fetchPlacements) {
  const [status, setStatus] = reactExports.useState("loading");
  const [projection, setProjection] = reactExports.useState(null);
  const requestGeneration = reactExports.useRef(0);
  const fetchRef = reactExports.useRef(fetchPlacements);
  fetchRef.current = fetchPlacements;
  const load = reactExports.useCallback(async () => {
    const generation = requestGeneration.current + 1;
    requestGeneration.current = generation;
    const current = () => generation === requestGeneration.current;
    const fail = (next) => {
      setStatus(next);
      setProjection(null);
    };
    try {
      const response = await fetchRef.current();
      if (!current()) return;
      if (response.status === 403) return fail("opt-out");
      if (response.status === 501 || response.status === 503 || response.status === 429) {
        const body = await response.json().catch(() => null);
        if (!current()) return;
        const code = body && typeof body.error === "string" ? body.error : null;
        return fail(code === "rate_limited" || response.status === 429 ? "rate-limited" : "unavailable");
      }
      if (!response.ok) return fail("unavailable");
      const parsed = parseDiscoveryProjection(await response.json().catch(() => null));
      if (!current()) return;
      if (!parsed) return fail("unavailable");
      if (!parsed.policyAllowed) return fail("opt-out");
      if (parsed.snapshot.state !== "ready" || !parsed.snapshot.enabled) return fail("unavailable");
      setProjection(parsed);
      setStatus("ready");
    } catch {
      if (current()) fail("offline");
    }
  }, []);
  reactExports.useEffect(() => {
    if (!active) return;
    let stopped = false;
    const tick = () => {
      if (stopped || document.hidden) return;
      void load();
    };
    const onVisibility = () => {
      if (!document.hidden) tick();
    };
    tick();
    const timer = window.setInterval(tick, DISCOVERY_REFRESH_MS);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      stopped = true;
      requestGeneration.current += 1;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [active, load]);
  return { status, projection };
}
function useJoinedDiscovery(feed, catalogExtensions) {
  return reactExports.useMemo(
    () => joinDiscoveryPlacements(
      feed.status === "ready" && feed.projection ? feed.projection.snapshot.placements : [],
      catalogExtensions,
      Date.now()
    ),
    [catalogExtensions, feed.projection, feed.status]
  );
}
const CAPABILITIES = {
  "browser.origin-reputation": {
    label: "Site reputation",
    checks: "Whether a website is known for phishing, malware or scams before an agent acts on it."
  },
  "browser.script-integrity": {
    label: "Script integrity",
    checks: "Whether scripts loaded on a page match known-bad or tampered versions."
  },
  "browser.page-data-risk": {
    label: "Page data risk",
    checks: "Whether a page asks for data it should not, such as credentials on a look-alike site."
  },
  "browser.download-reputation": {
    label: "Download reputation",
    checks: "Whether a file an agent downloads is known to be harmful."
  },
  "browser.site-policy": {
    label: "Site policy",
    checks: "Whether your organization allows agents to use a website."
  },
  "browser.action-check": {
    label: "Action check",
    checks: "Whether an action fits what you asked the agent to do. It never sees the page."
  }
};
const FACTS = {
  "target.origin": "The website's address without a path, such as https://shop.example",
  "target.site_group": "The registrable domain the website belongs to",
  "target.path_prefix": "The first part of the page path",
  "action.verb": "The kind of action, such as navigate or submit",
  "action.intent": "A short label for what the agent is trying to do",
  "page.script_hashes": "Fingerprints of the scripts on the page, never their contents",
  "download.sha256": "The fingerprint of a downloaded file, never the file",
  "guard.version": "The HOL Guard version",
  "asked.line": 'The "You asked" line from the card, which quotes your own request'
};
const STATES = {
  not_connected: "Not connected",
  connected: "Connected",
  key_invalid: "Key rejected",
  disabled: "Turned off"
};
const EFFECTS = {
  observe: "Record findings only",
  tighten: "Ask before risky actions",
  enforce: "Block dangerous sites"
};
function capabilityLabel(capability) {
  return CAPABILITIES[capability]?.label ?? capability;
}
function capabilityChecks(capability) {
  return CAPABILITIES[capability]?.checks ?? null;
}
const OPT_IN_ONLY_FACTS = /* @__PURE__ */ new Set(["target.path_prefix", "asked.line"]);
function factIsOptIn(fact) {
  return OPT_IN_ONLY_FACTS.has(fact);
}
function factDescription(fact) {
  return FACTS[fact] ?? fact;
}
function providerStateLabel(state) {
  return STATES[state];
}
function effectLabel(effect) {
  return EFFECTS[effect];
}
function providerErrorMessage(code) {
  switch (code) {
    case "provider_not_found":
      return "Guard does not ship this provider.";
    case "provider_capability_unavailable":
      return "Provider integrations are turned off on this device.";
    case "provider_managed_policy_unavailable":
      return "Guard could not read your organization's policy, so integrations are paused.";
    default:
      return "Guard could not load provider integrations.";
  }
}
const PROOF_MARGIN_MS = 1e4;
function connectOutcome(code) {
  switch (code) {
    case "provider_key_invalid":
      return "key_invalid";
    case "provider_rate_limited":
      return "rate_limited";
    case "provider_capability_unavailable":
    case "provider_managed_policy_unavailable":
      return "disabled";
    case "provider_proof_invalid":
    case "provider_connect_superseded":
      return "start_again";
    default:
      return "unreachable";
  }
}
const OUTCOME_TEXT = {
  connected: "Connected. Guard checked the key with the provider.",
  key_invalid: "The provider rejected this key. Check it and paste it again.",
  unreachable: "Guard could not reach the provider. Nothing was saved. Try again later.",
  rate_limited: "The provider is limiting requests right now. Nothing was saved. Try again in a minute.",
  disabled: "Provider integrations are turned off on this device, so nothing was saved.",
  start_again: "This connect request is no longer valid. Review what is shared and connect again."
};
function getKeyHref(obtainUrl) {
  const safe = safeHttpsUrl(obtainUrl);
  if (!safe) return null;
  const url = new URL(safe);
  url.searchParams.set("referrer_id", "holguard");
  return url.toString();
}
function sameSet(left, right) {
  return left.length === right.length && [...left].sort().join("\n") === [...right].sort().join("\n");
}
function sameDisclosure(left, right) {
  return sameSet(left.shares, right.shares) && sameSet(left.optInFacts, right.optInFacts) && sameSet(left.hosts, right.hosts);
}
async function runProviderConnect(shown, steps) {
  try {
    let proof = shown.challenge;
    if (steps.now() > shown.expiresAtMs - PROOF_MARGIN_MS) {
      const fresh = await steps.preview();
      if (!sameDisclosure(shown, fresh)) return { kind: "changed", preview: fresh };
      proof = fresh.challenge;
    }
    const detail = await steps.connect(proof);
    return { kind: "done", outcome: detail.summary.state === "connected" ? "connected" : "disabled", detail };
  } catch (error) {
    const code = error instanceof ProviderIntegrationApiError ? error.code : "provider_request_failed";
    return { kind: "done", outcome: connectOutcome(code) };
  }
}
function OptInToggle(props) {
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "flex min-h-11 items-start gap-3 text-sm text-brand-dark", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      "input",
      {
        type: "checkbox",
        className: "mt-1 size-4",
        checked: props.checked,
        onChange: (event) => props.onChange(event.target.checked)
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: factDescription(props.fact) })
  ] });
}
function ConnectReview(props) {
  const getKey = getKeyHref(props.obtainUrl);
  const ready = props.keyValue.trim().length > 0 && !props.pending;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(
    "form",
    {
      className: "space-y-5 p-6",
      onSubmit: (event) => {
        event.preventDefault();
        if (ready) props.onSubmit();
      },
      children: [
        props.changed ? /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "alert", className: "text-sm font-medium text-brand-dark", children: [
          props.name,
          " changed what it asks for since you opened this window. Review it before you connect."
        ] }) : null,
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: PULSE_LABEL_CLASS, children: "What leaves this device" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { className: "mt-2 list-disc space-y-1 pl-5 text-sm text-brand-dark", children: props.preview.shares.map((fact) => /* @__PURE__ */ jsxRuntimeExports.jsx("li", { children: factDescription(fact) }, fact)) }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-2 text-xs text-slate-500", children: [
            "Sent only to ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "font-mono break-all", children: props.preview.hosts.join(", ") })
          ] })
        ] }),
        props.preview.optInFacts.length > 0 ? /* @__PURE__ */ jsxRuntimeExports.jsxs("fieldset", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("legend", { className: PULSE_LABEL_CLASS, children: "Also share (optional)" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "mt-1", children: props.preview.optInFacts.map((fact) => /* @__PURE__ */ jsxRuntimeExports.jsx(
            OptInToggle,
            {
              fact,
              checked: props.optIn.includes(fact),
              onChange: (checked) => props.onOptInChange(fact, checked)
            },
            fact
          )) })
        ] }) : null,
        /* @__PURE__ */ jsxRuntimeExports.jsx(Field, { label: "API key", hint: "Guard stores the key encrypted on this device and never shows it again.", children: /* @__PURE__ */ jsxRuntimeExports.jsx(
          "input",
          {
            type: "password",
            autoComplete: "off",
            spellCheck: false,
            value: props.keyValue,
            onChange: (event) => props.onKeyChange(event.target.value),
            className: PULSE_INPUT_CLASS
          }
        ) }),
        getKey ? /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "a",
          {
            href: getKey,
            target: "_blank",
            rel: "noopener noreferrer",
            referrerPolicy: "no-referrer",
            className: "inline-flex min-h-11 items-center gap-1 text-sm font-medium text-brand-blue",
            children: [
              "Get a key from ",
              props.name,
              /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniArrowTopRightOnSquare, { className: "size-4", "aria-hidden": "true" })
            ]
          }
        ) : null,
        /* @__PURE__ */ jsxRuntimeExports.jsx(ErrorNote, { message: props.outcome && props.outcome !== "connected" ? OUTCOME_TEXT[props.outcome] : null }),
        /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { type: "submit", disabled: !ready, children: props.pending ? "Checking the key..." : "Connect and verify" })
      ]
    }
  );
}
function ProviderConnectDialog(props) {
  const [step, setStep] = reactExports.useState({ kind: "loading" });
  const [keyValue, setKeyValue] = reactExports.useState("");
  const [optIn, setOptIn] = reactExports.useState([]);
  const open = reactExports.useRef(true);
  reactExports.useEffect(() => {
    open.current = true;
    previewProviderConnect(props.providerId).then(
      (preview) => open.current && setStep({ kind: "review", preview, spent: false, outcome: null, changed: false }),
      (error) => open.current && setStep({
        kind: "error",
        message: providerErrorMessage(error instanceof ProviderIntegrationApiError ? error.code : "provider_request_failed")
      })
    );
    return () => {
      open.current = false;
    };
  }, [props.providerId]);
  const submit = reactExports.useCallback(async () => {
    if (step.kind !== "review") return;
    const key = keyValue.trim();
    const facts = optIn.filter((fact) => step.preview.optInFacts.includes(fact));
    setKeyValue("");
    setStep({ kind: "sending", preview: step.preview });
    const shown = step.spent ? { ...step.preview, expiresAtMs: 0 } : step.preview;
    const result = await runProviderConnect(shown, {
      now: () => Date.now(),
      preview: () => previewProviderConnect(props.providerId),
      connect: (proof) => connectProvider(props.providerId, { key, proof, enabledOptInFacts: facts })
    });
    if (!open.current) return;
    if (result.kind === "changed") {
      setStep({ kind: "review", preview: result.preview, spent: false, outcome: null, changed: true });
    } else if (result.outcome === "connected" && result.detail) {
      setStep({ kind: "connected", detail: result.detail });
    } else {
      setStep({ kind: "review", preview: step.preview, spent: true, outcome: result.outcome, changed: false });
    }
  }, [keyValue, optIn, props, step]);
  const canClose = step.kind !== "sending";
  const close = () => {
    if (canClose) props.onClose();
  };
  return /* @__PURE__ */ jsxRuntimeExports.jsx(GuardModalLayer, { ariaLabel: `Connect ${props.name}`, onClose: close, panelClassName: "w-full max-w-2xl", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "max-h-[90vh] overflow-y-auto rounded-3xl border border-brand-blue/15 bg-white shadow-2xl", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start justify-between gap-4 border-b border-slate-100 px-6 py-5", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: "Provider integration" }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("h3", { className: "mt-2 text-2xl font-semibold tracking-tight text-brand-dark", children: [
          "Connect ",
          props.name
        ] })
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(
        "button",
        {
          type: "button",
          onClick: close,
          hidden: !canClose,
          className: "inline-flex size-11 items-center justify-center rounded-full border border-slate-200 bg-white text-slate-500 hover:bg-slate-50 hover:text-brand-dark",
          "aria-label": `Close Connect ${props.name}`,
          children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniXMark, { className: "size-5", "aria-hidden": "true" })
        }
      )
    ] }),
    step.kind === "loading" ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", className: "p-6 text-sm text-slate-600", children: "Loading what this provider receives..." }) : null,
    step.kind === "error" ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-4 p-6", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(ErrorNote, { message: step.message }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "outline", onClick: props.onClose, children: "Close" })
    ] }) : null,
    step.kind === "review" || step.kind === "sending" ? /* @__PURE__ */ jsxRuntimeExports.jsx(
      ConnectReview,
      {
        name: props.name,
        preview: step.preview,
        obtainUrl: props.obtainUrl,
        optIn,
        onOptInChange: (fact, checked) => setOptIn((current) => checked ? [...current.filter((item) => item !== fact), fact] : current.filter((item) => item !== fact)),
        keyValue,
        onKeyChange: setKeyValue,
        outcome: step.kind === "review" ? step.outcome : null,
        changed: step.kind === "review" && step.changed,
        pending: step.kind === "sending",
        onSubmit: () => void submit()
      }
    ) : null,
    step.kind === "connected" ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-4 p-6", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", className: "text-sm text-brand-dark", children: OUTCOME_TEXT.connected }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { onClick: props.onClose, children: "Done" })
    ] }) : null
  ] }) });
}
function plural(count, one, many) {
  return `${count} ${count === 1 ? one : many}`;
}
function ProviderNoiseSection(props) {
  const { noise } = props;
  const rows2 = [
    { label: "Reviews it caused", value: noise.reviews },
    { label: "Of those, you allowed", value: noise.allowedThrough },
    { label: "Blocks", value: noise.blocks },
    { label: "Reviews held back by Observe", value: noise.wouldHaveReviewed }
  ];
  const quiet = noise.reviews + noise.blocks + noise.wouldHaveReviewed === 0 && noise.quietedReasonCodes.length === 0;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { "aria-labelledby": "provider-noise", className: EXTENSION_PANEL_CLASS, children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("h2", { id: "provider-noise", className: "text-base font-semibold text-brand-dark", children: [
      "Last ",
      plural(noise.windowDays, "day", "days")
    ] }),
    quiet ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-sm text-brand-dark/70", children: "This provider has not changed any decision." }) : /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("dl", { className: "mt-3 grid grid-cols-2 gap-3 sm:grid-cols-4", children: rows2.map((row) => /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("dt", { className: "text-xs text-brand-dark/60", children: row.label }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("dd", { className: "text-lg font-semibold tabular-nums text-brand-dark", children: row.value })
      ] }, row.label)) }),
      noise.quietedReasonCodes.length > 0 ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-4", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm font-medium text-brand-dark", children: "Shown only as findings" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { className: "mt-1 space-y-1 text-sm text-brand-dark/80", children: noise.quietedReasonCodes.map((entry) => /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "font-mono", children: entry.code }),
          " · ",
          plural(entry.count, "time", "times")
        ] }, entry.code)) })
      ] }) : null
    ] })
  ] });
}
function progress(row) {
  return row.compared < row.needed ? `${row.compared} of ${row.needed} answers compared so far.` : `${row.compared} answers compared. The trial is complete.`;
}
function ProviderTrialSection(props) {
  if (props.comparisons.length === 0) return null;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { "aria-labelledby": "provider-trial", className: EXTENSION_PANEL_CLASS, children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { id: "provider-trial", className: "text-base font-semibold text-brand-dark", children: "Trial" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-sm text-brand-dark/70", children: "Guard records these answers and compares them with its own decisions. They do not change what Guard does." }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { className: "mt-3 space-y-4", children: props.comparisons.map((row) => /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm font-medium text-brand-dark", children: capabilityLabel(row.capability) }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm text-brand-dark/70", children: progress(row) }),
      row.compared > 0 ? /* @__PURE__ */ jsxRuntimeExports.jsx("dl", { className: "mt-2 grid grid-cols-1 gap-3 sm:grid-cols-3", children: [
        { label: "Agreed with Guard", value: row.agreed },
        { label: "Questions it would add", value: row.providerOnly },
        { label: "Stops it had no warning for", value: row.guardOnly }
      ].map((entry) => /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("dt", { className: "text-xs text-brand-dark/70", children: entry.label }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("dd", { className: "text-lg font-semibold tabular-nums text-brand-dark", children: entry.value })
      ] }, entry.label)) }) : null
    ] }, row.capability)) })
  ] });
}
function ProviderQuietedSection(props) {
  const [pending, setPending] = reactExports.useState(null);
  const [failure, setFailure] = reactExports.useState(null);
  if (props.reasons.length === 0) return null;
  const restore = async (code) => {
    setPending(code);
    setFailure(null);
    try {
      await undoProviderQuiet(props.providerId, code);
      props.onChanged();
    } catch (error) {
      setFailure(error instanceof ProviderIntegrationApiError ? error.code : "provider_request_failed");
    } finally {
      setPending(null);
    }
  };
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { "aria-labelledby": "provider-quieted", className: EXTENSION_PANEL_CLASS, children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { id: "provider-quieted", className: "text-base font-semibold text-brand-dark", children: "Reasons you stopped being asked about" }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1 text-sm text-brand-dark/70", children: [
      "Guard still records these from ",
      props.providerName,
      " as findings. Its own checks still ask. Undo to be asked again."
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { className: "mt-3 space-y-2", children: props.reasons.map((code) => /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { className: "flex min-h-11 flex-wrap items-center justify-between gap-3", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "font-mono text-sm text-brand-dark", children: code }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(
        "button",
        {
          type: "button",
          disabled: pending !== null,
          "aria-label": `Ask again about ${code}`,
          onClick: () => void restore(code),
          className: "min-h-11 rounded-xl border border-brand-dark/20 px-4 text-sm font-semibold text-brand-dark disabled:opacity-60",
          children: pending === code ? "Undoing…" : "Undo"
        }
      )
    ] }, code)) }),
    failure ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", className: "mt-2 text-sm text-red-700", children: providerErrorMessage(failure) }) : null
  ] });
}
const NO_SPONSORS = /* @__PURE__ */ new Set();
function useLoad(read) {
  const [state, setState] = reactExports.useState({ kind: "loading" });
  const showLoading = reactExports.useCallback(() => setState({ kind: "loading" }), []);
  const { fresh, again } = usePageRead(read, showLoading, (answer) => {
    if ("value" in answer) {
      setState({ kind: "ready", value: answer.value });
      return;
    }
    const code = answer.error instanceof ProviderIntegrationApiError ? answer.error.code : "provider_request_failed";
    const unreachable = answer.error instanceof Error && guardIsUnreachable(answer.error.message);
    setState((current) => current.kind === "ready" ? current : { kind: "error", code, unreachable });
  });
  const restart = reactExports.useCallback(() => {
    showLoading();
    void fresh();
  }, [fresh, showLoading]);
  return { state, restart, refresh: fresh, again };
}
function BackLink(props) {
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(
    "a",
    {
      href: props.href,
      onClick: (event) => followExtensionsLink(event, props.href),
      className: "inline-flex min-h-11 items-center gap-1.5 text-sm font-medium text-brand-blue",
      children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniArrowLeft, { className: "size-4", "aria-hidden": "true" }),
        props.label
      ]
    }
  );
}
const STATE_TONE = {
  connected: "guard-extensions-tone-safe",
  not_connected: "",
  key_invalid: "guard-extensions-tone-danger",
  disabled: "guard-extensions-tone-attention"
};
function ProviderStateChip(props) {
  return /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: `${EXTENSION_CHIP_CLASS} ${STATE_TONE[props.state]}`, children: providerStateLabel(props.state) });
}
function FixtureChip(props) {
  if (!props.fixture) return null;
  return /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: `${EXTENSION_CHIP_CLASS} guard-extensions-tone-attention`, title: "Served by a local test run. Not a real provider.", children: "Test fixture" });
}
function VerificationLabel(props) {
  if (props.verified) {
    return /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "inline-flex items-center gap-1 text-sm text-brand-dark/80", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniCheckBadge, { className: "size-4 text-brand-blue", "aria-hidden": "true" }),
      props.publisher ? `Verified publisher: ${props.publisher}` : "Verified publisher"
    ] });
  }
  return /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "text-sm text-brand-dark/70", children: props.publisher ? `Published by ${props.publisher}. HOL has not verified this publisher.` : "Unverified publisher" });
}
function SponsoredChip(props) {
  if (!props.sponsored) return null;
  return /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "guard-sponsor-label", "data-sponsored-label": true, title: "Paid placement. Nothing connects until you add your own key.", children: sponsoredCardLabel(false) });
}
function orderProviders(providers, sponsoredIds) {
  return [...providers.filter((p) => sponsoredIds.has(p.id)), ...providers.filter((p) => !sponsoredIds.has(p.id))];
}
function ProviderListView(props) {
  const sponsoredIds = props.sponsoredIds ?? NO_SPONSORS;
  if (props.providers.length === 0) {
    return /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "py-3 text-sm text-brand-dark/80", children: "No provider integrations ship with this version of Guard yet." });
  }
  return /* @__PURE__ */ jsxRuntimeExports.jsx(jsxRuntimeExports.Fragment, { children: orderProviders(props.providers, sponsoredIds).map((provider) => /* @__PURE__ */ jsxRuntimeExports.jsxs(
    "a",
    {
      href: providerHref(provider.id),
      onClick: (event) => followExtensionsLink(event, providerHref(provider.id)),
      className: "flex min-h-11 flex-wrap items-center gap-x-4 gap-y-2 py-3 hover:bg-slate-50/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40",
      children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(IconTile, { icon: HiMiniShieldCheck, tone: provider.state === "connected" ? "safe" : "neutral", small: true }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "min-w-0 flex-1 basis-56", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "block font-medium text-brand-dark", children: provider.name }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "block text-sm text-brand-dark/70", children: provider.summary }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "mt-0.5 block text-xs text-brand-dark/60", children: provider.capabilities.map(capabilityLabel).join(", ") })
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "flex items-center gap-2", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(SponsoredChip, { sponsored: sponsoredIds.has(provider.id) }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(FixtureChip, { fixture: provider.fixture }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(ProviderStateChip, { state: provider.state }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniChevronRight, { className: "size-4 text-brand-dark/50", "aria-hidden": "true" })
        ] })
      ]
    },
    provider.id
  )) });
}
function ExternalLink(props) {
  const href = safeHttpsUrl(props.href);
  if (!href) return null;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("a", { href, target: "_blank", rel: "noopener noreferrer", className: "inline-flex min-h-11 items-center gap-1 text-sm font-medium text-brand-blue", children: [
    props.label,
    /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniArrowTopRightOnSquare, { className: "size-4", "aria-hidden": "true" })
  ] });
}
function ProviderDetailView(props) {
  const { detail } = props;
  const { summary } = detail;
  const optInNote = (fact) => !factIsOptIn(fact) ? "" : detail.enabledOptInFacts.includes(fact) ? " (you turned this on)" : " (only if you turn it on)";
  const connectLabel = summary.state === "connected" ? "Replace key" : "Connect";
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "w-full space-y-4", "data-testid": "provider-detail-view", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(BackLink, { href: BROWSER_SETTINGS_HREF, label: "Browser settings" }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("header", { className: "flex flex-wrap items-start justify-between gap-3", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("h1", { className: "text-2xl font-semibold text-brand-dark", children: summary.name }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-sm text-brand-dark/70", children: summary.summary }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "mt-2", children: /* @__PURE__ */ jsxRuntimeExports.jsx(VerificationLabel, { verified: summary.verified, publisher: detail.publisherName }) })
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center gap-3", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(FixtureChip, { fixture: summary.fixture }),
        /* @__PURE__ */ jsxRuntimeExports.jsx(ProviderStateChip, { state: summary.state }),
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          "button",
          {
            type: "button",
            onClick: props.onConnect,
            className: "min-h-11 rounded-xl bg-brand-blue px-4 text-sm font-semibold text-white",
            children: connectLabel
          }
        )
      ] })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { "aria-labelledby": "provider-checks", className: EXTENSION_PANEL_CLASS, children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { id: "provider-checks", className: "text-base font-semibold text-brand-dark", children: "What it checks" }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { className: "mt-3 space-y-3", children: detail.settings.map((setting) => /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-medium text-brand-dark", children: capabilityLabel(setting.capability) }),
        capabilityChecks(setting.capability) ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm text-brand-dark/70", children: capabilityChecks(setting.capability) }) : null,
        summary.state === "connected" ? /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1 text-xs text-brand-dark/60", children: [
          effectLabel(setting.effect),
          setting.requireFreshCheck ? " · waits for a fresh check" : ""
        ] }) : null
      ] }, setting.capability)) })
    ] }),
    summary.state === "connected" ? /* @__PURE__ */ jsxRuntimeExports.jsx(ProviderTrialSection, { comparisons: detail.comparisons }) : null,
    summary.state === "connected" ? /* @__PURE__ */ jsxRuntimeExports.jsx(ProviderNoiseSection, { noise: detail.noise }) : null,
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      ProviderQuietedSection,
      {
        providerId: summary.id,
        providerName: summary.name,
        reasons: detail.quietedReasons,
        onChanged: props.onChanged ?? (() => void 0)
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { "aria-labelledby": "provider-shares", className: EXTENSION_PANEL_CLASS, children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { id: "provider-shares", className: "text-base font-semibold text-brand-dark", children: "What leaves this device" }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-sm text-brand-dark/70", children: "Each lookup sends only these facts. Page contents and form data stay here. Your API key goes only to the provider's hosts, to authenticate each lookup." }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { className: "mt-3 list-disc space-y-1 pl-5 text-sm text-brand-dark", children: detail.shares.map((fact) => /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { children: [
        factDescription(fact),
        optInNote(fact)
      ] }, fact)) }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-3 text-sm text-brand-dark/70", children: [
        "Guard calls only ",
        detail.hosts.length === 1 ? "this host" : "these hosts",
        ":",
        " ",
        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "font-mono break-all", children: detail.hosts.join(", ") })
      ] })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { "aria-labelledby": "provider-publisher", className: EXTENSION_PANEL_CLASS, children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { id: "provider-publisher", className: "text-base font-semibold text-brand-dark", children: "Publisher and terms" }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-sm text-brand-dark/80", children: detail.publisherName }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-2 flex flex-wrap gap-x-4", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(ExternalLink, { href: detail.publisherUrl, label: "Publisher site" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx(ExternalLink, { href: detail.privacyUrl, label: "Privacy policy" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx(ExternalLink, { href: detail.termsUrl, label: "Terms" })
      ] })
    ] })
  ] });
}
function ProviderListPanel() {
  const { state, again } = useLoad(fetchProviderList);
  const feed = useDiscoveryFeed(true, fetchDiscoveryPlacements);
  const placements = feed.status === "ready" ? feed.projection?.snapshot.placements ?? [] : [];
  const providers = state.kind === "ready" ? state.value : [];
  const sponsored = reactExports.useMemo(() => sponsoredProviderIds(joinProviderPlacements(placements, providers, Date.now())), [placements, providers]);
  if (state.kind === "loading") return /* @__PURE__ */ jsxRuntimeExports.jsx(ExtensionsLoadingState, { label: "Loading providers" });
  if (state.kind === "error") {
    return /* @__PURE__ */ jsxRuntimeExports.jsx(ExtensionsLoadError, { title: "Providers unavailable", detail: providerErrorMessage(state.code), unreachable: state.unreachable, onRetry: again });
  }
  return /* @__PURE__ */ jsxRuntimeExports.jsx(ProviderListView, { providers: state.value, sponsoredIds: sponsored });
}
function MovedToBrowserSettings() {
  reactExports.useEffect(() => redirectToBrowserSettings(), []);
  return /* @__PURE__ */ jsxRuntimeExports.jsx(ExtensionsLoadingState, { label: "Opening Browser settings" });
}
function ProviderDetailPage(props) {
  const read = reactExports.useCallback((signal) => fetchProviderDetail(props.providerId, signal), [props.providerId]);
  const { state, restart, refresh, again } = useLoad(read);
  const [connecting, setConnecting] = reactExports.useState(false);
  const connectingRef = reactExports.useRef(false);
  const openConnect = (open) => {
    connectingRef.current = open;
    setConnecting(open);
  };
  const reloadAfterUndo = reactExports.useCallback(() => {
    if (!connectingRef.current) restart();
  }, [restart]);
  if (state.kind === "loading") return /* @__PURE__ */ jsxRuntimeExports.jsx(ExtensionsLoadingState, { label: "Loading provider" });
  if (state.kind === "error" && state.code === "provider_not_found") {
    return /* @__PURE__ */ jsxRuntimeExports.jsx(
      ExtensionsNotFound,
      {
        title: "Provider not found",
        detail: providerErrorMessage(state.code),
        onBack: () => navigateExtensions(BROWSER_SETTINGS_HREF)
      }
    );
  }
  if (state.kind === "error") {
    return /* @__PURE__ */ jsxRuntimeExports.jsx(ExtensionsLoadError, { title: "Provider unavailable", detail: providerErrorMessage(state.code), unreachable: state.unreachable, onRetry: again });
  }
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(ProviderDetailView, { detail: state.value, onConnect: () => openConnect(true), onChanged: reloadAfterUndo }),
    connecting ? /* @__PURE__ */ jsxRuntimeExports.jsx(
      ProviderConnectDialog,
      {
        providerId: props.providerId,
        name: state.value.summary.name,
        obtainUrl: state.value.obtainUrl,
        onClose: () => {
          openConnect(false);
          void refresh();
        }
      }
    ) : null
  ] });
}
function IntegrationsWorkspace(props) {
  return props.route.kind === "integrations" ? /* @__PURE__ */ jsxRuntimeExports.jsx(MovedToBrowserSettings, {}) : /* @__PURE__ */ jsxRuntimeExports.jsx(ProviderDetailPage, { providerId: props.route.providerId }, props.route.providerId);
}
export {
  profileModeLabel as $,
  ACTION as A,
  BROWSER_AREA_HREF as B,
  previewHistory as C,
  settledMessage as D,
  ErrorNote as E,
  Field as F,
  Empty as G,
  Row as H,
  IconTile as I,
  passwordUse as J,
  suggestedName as K,
  removePassword as L,
  savePassword as M,
  whole as N,
  routeStateLabel as O,
  PULSE_INPUT_CLASS as P,
  Details as Q,
  RowList as R,
  Section as S,
  lastAnswered as T,
  connectionDriverName as U,
  protectionLabel as V,
  intentLabel as W,
  reportHold as X,
  askAgain as Y,
  Identifier as Z,
  sessionHeadline as _,
  PULSE_SITE_URL as a,
  profileModeDetail as a0,
  targetLabel as a1,
  remainingLabel as a2,
  shortHash as a3,
  unlistedToolsReport as a4,
  Group as a5,
  promptCountText as a6,
  SITE_GRANT_SUGGESTION as a7,
  siteRowLabel as a8,
  hiddenSitesNote as a9,
  withRouteStatus as aa,
  browserHeroSummary as ab,
  siteSections as ac,
  fetchBrowserArea as ad,
  isBrowserAreaPath as ae,
  parseIntegrationsRoute as af,
  IntegrationsWorkspace as ag,
  PULSE_LABEL_CLASS as b,
  ProviderListPanel as c,
  fetchBrowserDrivers as d,
  BrowserProtectionApiError as e,
  followExtensionsLink as f,
  browserErrorMessage as g,
  providerHref as h,
  useJoinedDiscovery as i,
  pushExtensionHistory as j,
  BROWSER_SETTINGS_HREF as k,
  BROWSER_AREA_DENSITIES as l,
  densityLabel as m,
  isRecord as n,
  readJson as o,
  pulseCooldownLabel as p,
  codeOf as q,
  replaceExtensionHistory as r,
  applyBrowserChange as s,
  text as t,
  useDiscoveryFeed as u,
  previewQuestion as v,
  previewBlock as w,
  previewForget as x,
  previewRevoke as y,
  previewDevice as z
};
