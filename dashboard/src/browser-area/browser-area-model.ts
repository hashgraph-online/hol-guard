import type {
  BrowserAreaData,
  BrowserChangePreview,
  BrowserProfileMode,
  BrowserPromptCountRow,
  BrowserSessionRow,
  BrowserSiteRow,
} from "./browser-area-api";

export const BROWSER_AREA_HREF = "/extensions/browser";
/** Where browser configuration lives: provider connections and driver profiles. */
export const BROWSER_SETTINGS_HREF = "/settings?section=browser";

/** Densities change what the page shows, never what it asks the daemon. */
export type BrowserAreaDensity = "simple" | "advanced" | "developer";
export const BROWSER_AREA_DENSITIES: readonly BrowserAreaDensity[] = ["simple", "advanced", "developer"];

export function densityLabel(density: BrowserAreaDensity): string {
  return { simple: "Simple", advanced: "Advanced", developer: "Developer" }[density];
}

export function isBrowserAreaPath(pathname: string): boolean {
  const path = pathname.endsWith("/") ? pathname.slice(0, -1) : pathname;
  return path === BROWSER_AREA_HREF;
}

export function profileModeLabel(mode: BrowserProfileMode): string {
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

export function profileModeDetail(mode: BrowserProfileMode): string {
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

const TARGET_LABELS: Record<string, string> = {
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
  "deny-site-group": "Blocked on a site and its related sites",
};

export function targetLabel(target: string): string {
  return TARGET_LABELS[target] ?? target;
}

export function remainingLabel(seconds: number | null): string {
  if (seconds === null) return "Until you remove it";
  if (seconds < 60) return "Less than a minute left";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min left`;
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  return rest === 0 ? `${hours} h left` : `${hours} h ${rest} min left`;
}

export type SiteEntry = {
  /** The text a forget or block names: an origin, or a site group. */
  site: string;
  rows: BrowserSiteRow[];
};

/**
 * `hiddenAllowed` and `hiddenBlocked` count remembered rows the daemon could not name: their site
 * is open in no session, so only its digest is known. Guard still applies them.
 */
export type SiteSections = { allowed: SiteEntry[]; ask: string[]; blocked: SiteEntry[]; hiddenAllowed: number; hiddenBlocked: number };

function siteKey(row: BrowserSiteRow): string | null {
  return row.site ?? row.siteGroup;
}

function grouped(rows: BrowserSiteRow[]): SiteEntry[] {
  const bySite = new Map<string, BrowserSiteRow[]>();
  for (const row of rows) {
    const key = siteKey(row);
    if (key === null) continue;
    bySite.set(key, [...(bySite.get(key) ?? []), row]);
  }
  return [...bySite.entries()]
    .map(([site, entries]) => ({ site, rows: entries }))
    .sort((left, right) => left.site.localeCompare(right.site));
}

/** The host of an origin, or null when it does not parse. */
function originHost(origin: string): string | null {
  try {
    return new URL(origin).hostname.toLowerCase();
  } catch {
    return null;
  }
}

/** Whether a site group block covers an origin: its host is the group or a subdomain of it. */
function underGroup(origin: string, groups: readonly string[]): boolean {
  const host = originHost(origin);
  if (host === null) return false;
  return groups.some((group) => {
    const name = group.toLowerCase();
    return host === name || host.endsWith(`.${name}`);
  });
}

/**
 * Remembered allows, remembered blocks, and the sites live sessions are on that Guard has no
 * choice for, which ask. A site with a block is listed only as blocked: a block wins over allows.
 * A session origin under a live grant or a blocked site group does not ask, so it is not listed
 * as one: the grant appears with the live grants, and the group with the blocks.
 */
export function siteSections(data: Pick<BrowserAreaData, "sites" | "sessions" | "grants">): SiteSections {
  const blockRows = data.sites.filter((row) => row.decision === "block");
  const blocked = grouped(blockRows);
  const blockedSites = new Set(blocked.map((entry) => entry.site));
  const blockedGroups = blockRows.flatMap((row) => (row.site === null && row.siteGroup !== null ? [row.siteGroup] : []));
  const allowed = grouped(data.sites.filter((row) => row.decision === "allow")).filter((entry) => !blockedSites.has(entry.site));
  const granted = data.grants.flatMap((grant) => (grant.site === null ? [] : [grant.site]));
  const settled = new Set([...blockedSites, ...allowed.map((entry) => entry.site), ...granted]);
  const ask = [...new Set(data.sessions.flatMap((session) => (session.currentOrigin === null ? [] : [session.currentOrigin])))]
    .filter((origin) => !settled.has(origin) && !underGroup(origin, blockedGroups))
    .sort();
  const hidden = (decision: BrowserSiteRow["decision"]) => data.sites.filter((row) => row.decision === decision && siteKey(row) === null).length;
  return { allowed, ask, blocked, hiddenAllowed: hidden("allow"), hiddenBlocked: hidden("block") };
}

/** Copy for remembered rows the page cannot name, or null when there are none. */
export function hiddenSitesNote(count: number, decision: "allow" | "block"): string | null {
  if (count === 0) return null;
  const noun = decision === "allow" ? "allow" : "block";
  const choices = count === 1 ? `1 remembered ${noun} is` : `${count} remembered ${noun}s are`;
  return `${choices} for a site no session has open, so Guard cannot name it here. Guard still applies ${count === 1 ? "it" : "them"}.`;
}

/** BP-T171: the count line under a site that asks. */
export function promptCountText(count: BrowserPromptCountRow): string {
  const times = count.raised === 1 ? "once" : `${count.raised} times`;
  const asked = `Guard asked ${times} on this site. You allowed ${count.allowed} and denied ${count.denied}.`;
  if (count.expired === 0) return asked;
  return `${asked} ${count.expired === 1 ? "1 card" : `${count.expired} cards`} expired with no answer.`;
}

/** The covering grant, offered only as advice: it is filed from the next card, never from here. */
export const SITE_GRANT_SUGGESTION =
  "You allowed every ask here. To stop them, choose Allow on this site the next time a card asks.";

export function siteRowLabel(row: BrowserSiteRow): string {
  const what = row.verb ?? row.category;
  const base = targetLabel(row.target);
  return what === null ? base : `${base}: ${what}`;
}

export function sessionHeadline(session: BrowserSessionRow): string {
  return session.currentOrigin === null ? `${session.harness}, no page open yet` : `${session.harness} on ${session.currentOrigin}`;
}

export function shortHash(value: string | null): string {
  if (value === null || value === "") return "none";
  return value.length > 16 ? `${value.slice(0, 16)}…` : value;
}

export function previewQuestion(preview: BrowserChangePreview): string {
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
      return `Forget this device? This removes ${plural(preview.rowCount, "live grant", "live grants")}, the recent sessions, and every connected browser provider with its key.`;
  }
}

export function settledMessage(preview: BrowserChangePreview): string {
  return preview.kind === "block" ? `${preview.subject} is already blocked.` : `Guard remembers nothing for ${preview.subject}.`;
}

const ERROR_COPY: Record<string, string> = {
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
  browser_ask_already_asked_again: "Guard already asked again once. Ask the agent to try the action again.",
};

const INTENT_LABEL: Record<string, string> = {
  "browser.navigation": "Open a page",
  "browser.interact": "Click or type on a page",
  "browser.inspect": "Read a page",
  "browser.transfer": "Download or upload a file",
  "browser.privileged": "Run a privileged browser action",
};

/** BPN-T031: what the expired card asked about, in words. */
export function intentLabel(intent: string): string {
  return INTENT_LABEL[intent] ?? intent;
}

export function browserErrorMessage(code: string): string {
  return ERROR_COPY[code] ?? "Guard could not finish that. Try again.";
}

export type BrowserHeroSummary = {
  tone: "clear" | "review";
  badge: string;
  title: string;
  detail: string;
  facts: string[];
  liveLabel: string;
};

function plural(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`;
}

/**
 * The line the Browser page opens with, read from the sessions Guard sees. A session on a profile
 * that reaches the person's sign-ins, or one Guard cannot place, is the one thing worth a second look.
 */
export function browserHeroSummary(data: Pick<BrowserAreaData, "sites" | "sessions" | "grants">): BrowserHeroSummary {
  const sections = siteSections(data);
  const exposed = data.sessions.filter((session) => session.sharedProfile || session.profileMode === "unknown");
  const hiddenChoices = sections.hiddenAllowed + sections.hiddenBlocked;
  const facts = [
    plural(data.sessions.length, "live session", "live sessions"),
    plural(data.grants.length, "live grant", "live grants"),
    plural(sections.allowed.length, "site allowed", "sites allowed"),
    plural(sections.blocked.length, "site blocked", "sites blocked"),
    // Rows count choices, not sites: one unopened site can hold several remembered rows.
    ...(hiddenChoices > 0 ? [plural(hiddenChoices, "choice for an unopened site", "choices for unopened sites")] : []),
  ];
  const confirmed = exposed.filter((session) => session.sharedProfile);
  if (confirmed.length === 0 && exposed.length > 0) {
    return {
      tone: "review",
      badge: "Profile not known",
      title: exposed.length === 1 ? "Guard cannot tell which profile an agent uses." : `Guard cannot tell which profile ${exposed.length} agents use.`,
      detail: "If it is your everyday profile, the agent could reach your sign-ins and saved data, so Guard asks before sensitive actions.",
      facts,
      liveLabel: "Browser sessions",
    };
  }
  if (exposed.length > 0) {
    return {
      tone: "review",
      badge: "Everyday profile in reach",
      title: exposed.length === 1 ? "An agent can reach your signed-in sites." : `${exposed.length} agents may reach your signed-in sites.`,
      detail: "Their browser profile holds your sign-ins and saved data, so Guard asks more often before sensitive actions.",
      facts,
      liveLabel: "Browser sessions",
    };
  }
  if (data.sessions.length > 0) {
    return {
      tone: "clear",
      badge: "Separate profiles",
      title: "Agents browse apart from your sign-ins.",
      detail: "Every live session uses its own profile, so your signed-in sites and saved data are out of reach.",
      facts,
      liveLabel: "Browser sessions",
    };
  }
  return {
    tone: "clear",
    badge: "Ready",
    title: "No agent is driving a browser.",
    detail: "Guard asks before a sensitive action on any site you have not allowed.",
    facts,
    liveLabel: "Browser protection",
  };
}
