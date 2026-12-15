import { HiMiniGlobeAlt } from "react-icons/hi2";
import type { GuardBrowserCardV1 } from "../guard-types";
import { browserAddressClassLabel, browserAddressFlagLabel, browserSiteLabel } from "../mcp-call/browser-card";
import { CardRow, Flag } from "./browser-call-parts";

/** The host in ASCII (`xn--`) form, as core names its owner. */
function asciiHost(host: string): string {
  try {
    return new URL(`http://${host}`).hostname;
  } catch {
    return host.toLowerCase();
  }
}

/**
 * The full host, with its registrable domain (who owns the site) set apart, so a long host such as
 * `login.example.com.other.test` reads as `other.test`, not as the name at its start.
 */
function SiteName({ label, domain }: { label: string; domain: string | null }) {
  const shown = label.split(/[/:]/, 1)[0] ?? label;
  // DNS treats `other.test.` and `other.test` as one name; compare without the final dot, show it as sent.
  const host = shown.endsWith(".") ? shown.slice(0, -1) : shown;
  const owned = domain !== null && asciiHost(host).endsWith(`.${domain}`);
  // A Unicode host matches its owner only in ASCII form, so name the owner without marking letters in it.
  const marked = owned && host.toLowerCase().endsWith(`.${domain}`);
  return (
    <>
      {owned && (
        <span data-browser-site-owner="" className="font-mono text-[13px] font-semibold text-brand-dark">
          {domain}
        </span>
      )}
      <span
        className={owned ? "break-all font-mono text-xs text-brand-dark/70" : "break-all font-mono text-[13px] text-brand-dark"}
        title={label}
      >
        {marked ? (
          <>
            {host.slice(0, host.length - domain.length)}
            <strong className="font-semibold text-brand-dark">{domain}</strong>
            {label.slice(host.length)}
          </>
        ) : (
          label
        )}
      </span>
    </>
  );
}

/**
 * Whether an http origin stays on this computer. Hosts are compared in normalized form, so
 * `LOCALHOST.`, `localhost.` and `127.1` count the same as `localhost` and `127.0.0.1`. Browsers send
 * `0.0.0.0` and `[::]` to this computer as well.
 */
export function isLoopbackOrigin(origin: string): boolean {
  let host: string;
  try {
    host = new URL(origin).hostname.toLowerCase();
  } catch {
    return false;
  }
  if (host.endsWith(".")) host = host.slice(0, -1);
  return (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    /^127(?:\.\d{1,3}){3}$/.test(host) ||
    host === "0.0.0.0" ||
    host === "[::1]" ||
    host === "[::]" ||
    // An IPv4-mapped 127/8 address parses to `[::ffff:7fXX:XXXX]`; a mapped public address keeps its warning.
    /^\[::ffff:7f[0-9a-f]{2}:[0-9a-f]{1,4}\]$/.test(host)
  );
}

/** The site the step acts on, who owns it, and anything about its address worth a second look. */
export function BrowserSiteLine({ site }: { site: GuardBrowserCardV1["site"] }) {
  const label = browserSiteLabel(site.origin);
  const addressFlags = site.address_flags ?? [];
  // The label drops the scheme, so a page sent without encryption would otherwise read like any other.
  // Traffic to this computer or a private network does not cross the public web, so it is not flagged.
  const plaintext =
    site.origin !== null &&
    /^http:\/\//i.test(site.origin) &&
    !addressFlags.includes("local_network") &&
    !isLoopbackOrigin(site.origin);
  const looksLike = site.looks_like ?? null;
  const showFlags =
    looksLike !== null || plaintext || site.first_visit_in_task || site.left_granted_site || addressFlags.length > 0;
  return (
    <CardRow icon={HiMiniGlobeAlt} label="Site">
      {label !== null ? (
        <SiteName label={label} domain={site.registrable_domain ?? null} />
      ) : site.address_class ? (
        <span className="font-semibold text-brand-dark" data-browser-address-class={site.address_class}>
          {browserAddressClassLabel(site.address_class)}
        </span>
      ) : (
        <span className="text-brand-dark/80">Guard could not tell which site</span>
      )}
      {showFlags && (
        <span className="mt-1.5 flex flex-wrap gap-1.5">
          {looksLike !== null && (
            <Flag tone="attention">
              <span data-browser-looks-like="">Looks like {looksLike}, but is a different site</span>
            </Flag>
          )}
          {addressFlags.map((flag) => (
            <Flag key={flag} tone={flag === "ip_address" ? "note" : "attention"}>
              <span data-browser-address-flag={flag}>{browserAddressFlagLabel(flag)}</span>
            </Flag>
          ))}
          {plaintext && (
            <Flag tone="attention">
              <span data-browser-plaintext="">Not encrypted (http). Others on the network can see it</span>
            </Flag>
          )}
          {site.first_visit_in_task && <Flag tone="note">First visit in this task</Flag>}
          {site.left_granted_site && <Flag tone="attention">Outside the site you allowed</Flag>}
        </span>
      )}
    </CardRow>
  );
}
