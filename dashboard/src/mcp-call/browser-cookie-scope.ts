import type { GuardBrowserVerbV1 } from "../guard-types";
import type { McpFact } from "./mcp-call-types";

/**
 * Which cookies a browser cookie step touches, and on which sites.
 *
 * A cookie call usually names no URL, so Core's card has no site for it and
 * its headline says only "change cookies in the browser". Cookies are kept per
 * domain, not per page: a driver can set a cookie for another site than the
 * open page, and a call that names no domain can read or clear cookies on
 * every site. The person approving needs to see that before they allow it.
 *
 * Only cookie names and site names are shown. Cookie values never are.
 */

const COOKIE_VERBS: ReadonlySet<GuardBrowserVerbV1> = new Set(["cookie_read", "cookie_write"]);
/** A cookie name as RFC 6265 allows it, short enough to read at a glance. */
const COOKIE_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}$/;
const HOST = /^[a-z0-9-]+(?:\.[a-z0-9-]+)*$/;
const SHOWN = 3;
const WIDE_SUFFIX = " and its subdomains";
export const NO_COOKIE_SITE = "None named, so it may cover every site";
export const UNUSUAL_COOKIE_NAME = "a cookie with an unusual name";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function list(value: unknown): unknown[] {
  if (Array.isArray(value)) return value;
  return value === undefined || value === null ? [] : [value];
}

function cookieName(value: unknown): string | null {
  if (typeof value !== "string" || value.length === 0) return null;
  return COOKIE_NAME.test(value) ? value : UNUSUAL_COOKIE_NAME;
}

/** A cookie domain as a host. A leading dot also covers the subdomains. */
function domainSite(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim().toLowerCase();
  const wide = trimmed.startsWith(".");
  const host = wide ? trimmed.slice(1) : trimmed;
  if (host.length === 0 || host.length > 253 || !HOST.test(host)) return null;
  return wide ? `${host}${WIDE_SUFFIX}` : host;
}

function urlSite(value: unknown): string | null {
  if (typeof value !== "string") return null;
  try {
    const host = new URL(value).hostname.toLowerCase();
    return host.length > 0 && host.length <= 253 ? host : null;
  } catch {
    return null;
  }
}

function joined(values: string[]): string {
  const unique = [...new Set(values)];
  const more = unique.length - SHOWN;
  const shown = unique.slice(0, SHOWN).join(", ");
  return more > 0 ? `${shown} and ${more} more` : shown;
}

/** The open page's host, from the card's origin. */
function pageHost(origin: string | null): string | null {
  return origin === null ? null : urlSite(origin);
}

/** The cookies and sites a cookie step names, as facts for the card. */
export function cookieFacts(
  verb: GuardBrowserVerbV1,
  input: Record<string, unknown> | null,
  origin: string | null,
): McpFact[] {
  if (!COOKIE_VERBS.has(verb)) return [];
  const entries = [input ?? {}, ...list(input?.cookies).filter(isRecord)];
  const names: string[] = [];
  const sites: string[] = [];
  for (const entry of entries) {
    for (const name of [...list(entry.name), ...list(entry.names)]) {
      const shown = cookieName(name);
      if (shown !== null) names.push(shown);
    }
    for (const domain of list(entry.domain)) {
      const site = domainSite(domain);
      if (site !== null) sites.push(site);
    }
    for (const url of [...list(entry.url), ...list(entry.urls)]) {
      const site = urlSite(url);
      if (site !== null) sites.push(site);
    }
  }
  const facts: McpFact[] = [];
  if (names.length > 0) {
    facts.push({ label: names.length > 1 ? "Cookies" : "Cookie", value: joined(names), key: "browser_cookie_names" });
  }
  facts.push({ label: "Cookie site", value: siteText(sites, pageHost(origin)), key: "browser_cookie_sites" });
  return facts;
}

/** Whether a shown site reaches the open page: the same host, or a leading-dot parent of it. */
function covers(site: string, page: string): boolean {
  const host = site.split(" ")[0];
  return host === page || (site.endsWith(WIDE_SUFFIX) && page.endsWith(`.${host}`));
}

function siteText(sites: string[], page: string | null): string {
  if (sites.length === 0) return NO_COOKIE_SITE;
  const text = joined(sites);
  const elsewhere = page !== null && sites.some((site) => !covers(site, page));
  return elsewhere ? `${text}, not the open page's site` : text;
}
