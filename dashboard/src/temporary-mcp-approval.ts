import type {
  GuardApprovalRequest,
  GuardTemporaryMcpApproval,
  GuardTemporaryMcpGrantDuration,
  GuardTemporaryMcpGrantTarget,
} from "./guard-types";

const SITE_TARGETS = new Set<GuardTemporaryMcpGrantTarget>([
  "session-site",
  "site-verb",
  "site-category",
  "site",
  "site-group",
]);
/** The gate to the user's own browser: open it for this agent session, or for this agent tool. */
const GATE_SESSION_TARGET: GuardTemporaryMcpGrantTarget = "own-browser-session";
const GATE_ALWAYS_TARGET: GuardTemporaryMcpGrantTarget = "own-browser";
const TARGETS = new Set<GuardTemporaryMcpGrantTarget>([
  "exact",
  "category",
  "server",
  GATE_SESSION_TARGET,
  GATE_ALWAYS_TARGET,
  ...SITE_TARGETS,
]);
const DURATIONS = new Set<GuardTemporaryMcpGrantDuration>(["once", "15m", "1h", "5h", "session", "always"]);
/** The durable "Always allow <verb> on <site>" target. */
const DURABLE_TARGET: GuardTemporaryMcpGrantTarget = "site-verb";
const DURABLE_DURATION: GuardTemporaryMcpGrantDuration = "always";
/** The targets that take only `always`, and the ones that take `session`. */
const ALWAYS_TARGETS = new Set<GuardTemporaryMcpGrantTarget>([DURABLE_TARGET, GATE_ALWAYS_TARGET]);
const SESSION_TARGETS = new Set<GuardTemporaryMcpGrantTarget>(["session-site", GATE_SESSION_TARGET]);
/** The native bounds on a `session` grant: a site, and the gate to the user's own browser. */
const SESSION_BOUND_MS = 5 * 60 * 60_000;
const GATE_BOUND_MS = 8 * 60 * 60_000;

export function isSiteGrantTarget(target: GuardTemporaryMcpGrantTarget): boolean {
  return SITE_TARGETS.has(target);
}

export type TemporaryMcpApprovalOptions = Omit<GuardTemporaryMcpApproval, "eligible">;

function nonEmpty(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function validTargets(value: unknown): GuardTemporaryMcpGrantTarget[] {
  if (!Array.isArray(value)) return [];
  return [...new Set(value.filter((item): item is GuardTemporaryMcpGrantTarget => TARGETS.has(item as GuardTemporaryMcpGrantTarget)))];
}

function validDurations(value: unknown): GuardTemporaryMcpGrantDuration[] {
  if (!Array.isArray(value)) return [];
  return [...new Set(value.filter((item): item is GuardTemporaryMcpGrantDuration => DURATIONS.has(item as GuardTemporaryMcpGrantDuration)))];
}

export function parseTemporaryMcpApproval(value: unknown): GuardTemporaryMcpApproval | undefined {
  if (typeof value !== "object" || value === null) return undefined;
  const raw = value as Record<string, unknown>;
  if (
    raw.eligible !== true ||
    !nonEmpty(raw.server_name) ||
    !nonEmpty(raw.server_identity_hash) ||
    !nonEmpty(raw.category)
  ) {
    return undefined;
  }
  const allowedTargets = validTargets(raw.allowed_targets);
  const allowedDurations = validDurations(raw.allowed_durations);
  if (allowedTargets.length === 0 || allowedDurations.length === 0) return undefined;
  return {
    eligible: true,
    server_name: raw.server_name.trim(),
    server_identity_hash: raw.server_identity_hash,
    category: raw.category.trim(),
    target_label: nonEmpty(raw.target_label) ? raw.target_label.trim() : null,
    verb: nonEmpty(raw.verb) ? raw.verb.trim() : null,
    allowed_targets: allowedTargets,
    allowed_durations: allowedDurations,
    hard_risk_exclusions: Array.isArray(raw.hard_risk_exclusions)
      ? raw.hard_risk_exclusions.filter(nonEmpty).map((entry) => entry.trim())
      : [],
  };
}

export function temporaryMcpApprovalOptions(item: GuardApprovalRequest): TemporaryMcpApprovalOptions | null {
  const value = parseTemporaryMcpApproval(item.temporary_mcp_approval);
  if (value === undefined) return null;
  const { eligible: _, ...options } = value;
  return options;
}

export function defaultTemporaryMcpTarget(options: TemporaryMcpApprovalOptions): GuardTemporaryMcpGrantTarget {
  for (const preferred of ["site-category", "category"] as const) {
    if (options.allowed_targets.includes(preferred)) return preferred;
  }
  return options.allowed_targets[0];
}

/**
 * The durations the runtime accepts with `target`: `session` pairs only with `session-site` and the
 * session gate, which takes no other. `always` pairs only with `site-verb` and the standing gate,
 * which take no other.
 */
export function temporaryMcpDurationsFor(
  options: TemporaryMcpApprovalOptions,
  target: GuardTemporaryMcpGrantTarget,
): GuardTemporaryMcpGrantDuration[] {
  return options.allowed_durations.filter((duration) => {
    if (ALWAYS_TARGETS.has(target) || duration === DURABLE_DURATION) {
      return ALWAYS_TARGETS.has(target) && duration === DURABLE_DURATION;
    }
    if (target === GATE_SESSION_TARGET) return duration === "session";
    return duration !== "session" || SESSION_TARGETS.has(target);
  });
}

function fallbackDuration(durations: GuardTemporaryMcpGrantDuration[]): GuardTemporaryMcpGrantDuration {
  return durations.includes("once") ? "once" : (durations[0] ?? "once");
}

/** The duration that goes with a target the reviewer picks: the one they had when it still fits. */
export function temporaryMcpDurationForPick(
  options: TemporaryMcpApprovalOptions | null,
  target: GuardTemporaryMcpGrantTarget,
  duration: GuardTemporaryMcpGrantDuration,
): GuardTemporaryMcpGrantDuration {
  if (options === null) return "once";
  const durations = temporaryMcpDurationsFor(options, target);
  return durations.includes(duration) ? duration : fallbackDuration(durations);
}

/**
 * The durable "Always allow <verb> on <site>" grant the card's Always choice files, or null when
 * this request is not offered one. Without it the Always choice saves only the exact call.
 */
export function durableSiteGrantFields(
  options: TemporaryMcpApprovalOptions | null,
): { mcp_grant_target: GuardTemporaryMcpGrantTarget; mcp_grant_duration: GuardTemporaryMcpGrantDuration } | null {
  if (options === null || !options.allowed_targets.includes(DURABLE_TARGET)) return null;
  if (!temporaryMcpDurationsFor(options, DURABLE_TARGET).includes(DURABLE_DURATION)) return null;
  return { mcp_grant_target: DURABLE_TARGET, mcp_grant_duration: DURABLE_DURATION };
}

export function validTemporaryMcpSelection(
  options: TemporaryMcpApprovalOptions | null,
  target: GuardTemporaryMcpGrantTarget,
  duration: GuardTemporaryMcpGrantDuration,
): { target: GuardTemporaryMcpGrantTarget; duration: GuardTemporaryMcpGrantDuration } {
  if (options === null) return { target: "exact", duration: "once" };
  const pickedTarget = options.allowed_targets.includes(target) ? target : defaultTemporaryMcpTarget(options);
  // A longer choice belongs to the target the reviewer picked, never to the one that replaces it.
  const kept = pickedTarget === target && temporaryMcpDurationsFor(options, pickedTarget).includes(duration);
  return { target: pickedTarget, duration: kept ? duration : "once" };
}

export function temporaryMcpTargetLabel(
  target: GuardTemporaryMcpGrantTarget,
  options: TemporaryMcpApprovalOptions,
): string {
  const site = options.target_label ?? "this site";
  if (target === "exact") return "This exact call";
  if (target === "category") return "This browser capability";
  if (target === DURABLE_TARGET) return `${browserVerbLabel(options.verb)} on ${site}, always`;
  if (target === "site-category") return `${browserCapabilityLabel(options.category)} on ${site}`;
  if (target === "site") return `Routine calls on ${site}`;
  if (target === "site-group") return `${site} and its related sites`;
  if (target === "session-site" && options.category === DELEGATION_CATEGORY) {
    return `Work handed over on ${site}, this session`;
  }
  if (target === "session-site") return `${site} in this browser session`;
  if (target === GATE_SESSION_TARGET) return "Your own browser, this session";
  if (target === GATE_ALWAYS_TARGET) return "Your own browser, always";
  return `All routine calls from ${options.server_name}`;
}

export function browserCapabilityLabel(category: string): string {
  const labels: Record<string, string> = {
    browser_navigation: "Navigate",
    browser_inspection: "Inspect",
    browser_interaction: "Interact",
    [DELEGATION_CATEGORY]: "Hand over work",
  };
  return labels[category] ?? category.replace(/^browser_/, "").replaceAll("_", " ");
}

/** The category of a call that hands work on a site to the browser tool's own agent. */
export const DELEGATION_CATEGORY = "browser_privileged";

/** Whether the card opens or reads a page. Its session grant then covers opening and reading only. */
export function browserCategoryReadsOnly(category: string): boolean {
  return category === "browser_navigation" || category === "browser_inspection";
}

/** A plain label for the browser verb a durable allow names. */
export function browserVerbLabel(verb: string | null | undefined): string {
  if (!nonEmpty(verb)) return "This action";
  const labels: Record<string, string> = {
    navigate: "Navigate",
    read: "Read pages",
    click: "Click",
    type: "Type",
    key: "Press keys",
    select: "Select options",
    scroll: "Scroll",
    screenshot: "Take screenshots",
    upload: "Upload ordinary files",
    tab_control: "Manage tabs",
  };
  if (verb.startsWith("page-tool-")) return "Use this page's tool";
  return labels[verb] ?? verb.replaceAll("_", " ");
}

export function temporaryMcpDurationLabel(duration: GuardTemporaryMcpGrantDuration): string {
  return {
    once: "Once",
    "15m": "15 min",
    "1h": "1 hour",
    "5h": "5 hours",
    session: "This session",
    always: "Always",
  }[duration];
}

export function temporaryMcpAllowButtonLabel(duration: GuardTemporaryMcpGrantDuration): string {
  if (duration === "once") return "Approve once";
  if (duration === "session") return "Allow for this session";
  if (duration === DURABLE_DURATION) return "Always allow";
  return `Allow for ${temporaryMcpDurationLabel(duration)}`;
}

export function temporaryMcpExpiryLabel(
  duration: GuardTemporaryMcpGrantDuration,
  now: Date = new Date(),
  target?: GuardTemporaryMcpGrantTarget,
): string | null {
  // A durable allow has no expiry: it lasts until the user removes it.
  if (duration === "once" || duration === DURABLE_DURATION) return null;
  const milliseconds = {
    "15m": 15 * 60_000,
    "1h": 60 * 60_000,
    "5h": 5 * 60 * 60_000,
    session: target === GATE_SESSION_TARGET ? GATE_BOUND_MS : SESSION_BOUND_MS,
  }[duration];
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(new Date(now.getTime() + milliseconds));
}

function summaryCoverage(options: TemporaryMcpApprovalOptions, target: GuardTemporaryMcpGrantTarget): string {
  if (target === DURABLE_TARGET) return browserVerbLabel(options.verb);
  if (target === "session-site" && browserCategoryReadsOnly(options.category)) return "Open and read pages";
  if (options.category === DELEGATION_CATEGORY) return browserCapabilityLabel(options.category);
  if (target === "server" || target === "site" || target === "site-group" || target === "session-site") {
    return "Routine tools";
  }
  return browserCapabilityLabel(options.category);
}

export function temporaryMcpSummary(
  options: TemporaryMcpApprovalOptions,
  target: GuardTemporaryMcpGrantTarget,
  duration: GuardTemporaryMcpGrantDuration,
): string {
  if (target === GATE_SESSION_TARGET || target === GATE_ALWAYS_TARGET) {
    // Neither gate takes "once", so with it the button allows this call and files no grant.
    if (duration === "once") return ["Allow", options.server_name, "This call only"].join(" · ");
    return ["Allow", options.server_name, "Use your own browser", temporaryMcpDurationLabel(duration)].join(" · ");
  }
  return ["Allow", options.server_name, summaryCoverage(options, target), options.target_label, temporaryMcpDurationLabel(duration)]
    .filter(nonEmpty)
    .join(" · ");
}

export function buildTemporaryMcpResolutionFields(
  options: TemporaryMcpApprovalOptions | null,
  target: GuardTemporaryMcpGrantTarget,
  duration: GuardTemporaryMcpGrantDuration,
  persistExactAction = false,
): { mcp_grant_target: GuardTemporaryMcpGrantTarget; mcp_grant_duration: GuardTemporaryMcpGrantDuration } | Record<string, never> {
  if (
    persistExactAction ||
    options === null ||
    duration === "once" ||
    !options.allowed_targets.includes(target) ||
    !temporaryMcpDurationsFor(options, target).includes(duration)
  ) {
    return {};
  }
  return { mcp_grant_target: target, mcp_grant_duration: duration };
}
