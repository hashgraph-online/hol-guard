import type {
  GuardApprovalRequest,
  GuardBrowserSiteDeny,
  GuardBrowserSiteDenyDuration,
  GuardBrowserSiteDenyTarget,
} from "./guard-types";

/**
 * "Block on this site" (BP-T064, BP-T067). The native runtime offers it on the row as
 * `browser_site_deny`: the origin, its site group, the targets and the durations. A pick rides on
 * the exact-call block as `mcp_grant_target` and `mcp_grant_duration`; the runtime derives the
 * selector and the expiry again from the filed intent and refuses any pick it did not offer.
 */

const TARGETS = new Set<GuardBrowserSiteDenyTarget>(["deny-site", "deny-site-group"]);
const DURATIONS = new Set<GuardBrowserSiteDenyDuration>(["session", "always"]);

/** No site block: the plain block of this one call. */
export type BrowserSiteDenyPick = GuardBrowserSiteDenyTarget | "none";

function nonEmpty(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function known<T extends string>(value: unknown, allowed: Set<T>): T[] {
  if (!Array.isArray(value)) return [];
  return [...new Set(value.filter((item): item is T => allowed.has(item as T)))];
}

export function parseBrowserSiteDeny(value: unknown): GuardBrowserSiteDeny | null {
  if (typeof value !== "object" || value === null) return null;
  const raw = value as Record<string, unknown>;
  if (!nonEmpty(raw.site) || !nonEmpty(raw.site_group)) return null;
  const targets = known(raw.allowed_targets, TARGETS);
  const durations = known(raw.allowed_durations, DURATIONS);
  if (targets.length === 0 || durations.length === 0) return null;
  return {
    site: raw.site.trim(),
    site_group: raw.site_group.trim(),
    allowed_targets: targets,
    allowed_durations: durations,
  };
}

export function browserSiteDenyOptions(item: GuardApprovalRequest | null): GuardBrowserSiteDeny | null {
  return item ? parseBrowserSiteDeny(item.browser_site_deny) : null;
}

/** A block only tightens, so it starts on lasting until the user removes it. */
export function defaultBrowserSiteDenyDuration(options: GuardBrowserSiteDeny): GuardBrowserSiteDenyDuration {
  return options.allowed_durations.includes("always") ? "always" : options.allowed_durations[0];
}

export function browserSiteDenyTargetLabel(target: BrowserSiteDenyPick, options: GuardBrowserSiteDeny): string {
  if (target === "deny-site") return `Every browser action on ${options.site}`;
  if (target === "deny-site-group") return `Every browser action on ${options.site_group} and its related sites`;
  return "Only this call";
}

export function browserSiteDenyDurationLabel(duration: GuardBrowserSiteDenyDuration): string {
  return duration === "session" ? "This session" : "Until I remove it";
}

export function browserSiteDenyBlockLabel(target: BrowserSiteDenyPick): string | null {
  if (target === "deny-site") return "Block on this site";
  if (target === "deny-site-group") return "Block on related sites";
  return null;
}

/**
 * The fields a block submits. Nothing for "Only this call", a target or duration the row no longer
 * offers, or a block that is not on the exact call: the runtime files a site block only then.
 */
export function buildBrowserSiteDenyFields(
  options: GuardBrowserSiteDeny | null,
  target: BrowserSiteDenyPick,
  duration: GuardBrowserSiteDenyDuration,
  exactCallBlock: boolean,
): { mcp_grant_target: GuardBrowserSiteDenyTarget; mcp_grant_duration: GuardBrowserSiteDenyDuration } | Record<string, never> {
  if (
    !exactCallBlock ||
    options === null ||
    target === "none" ||
    !options.allowed_targets.includes(target) ||
    !options.allowed_durations.includes(duration)
  ) {
    return {};
  }
  return { mcp_grant_target: target, mcp_grant_duration: duration };
}
