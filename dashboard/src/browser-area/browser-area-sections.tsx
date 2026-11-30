import type { ReactNode } from "react";

import { followExtensionsLink, INTEGRATIONS_HREF, providerHref } from "../integrations/integrations-route";
import type { ProviderSummary } from "../integrations/provider-integrations-api";
import { EXTENSION_CHIP_CLASS, EXTENSION_PANEL_CLASS, EXTENSION_ROW_CLASS } from "../protection-center/protection-surface";
import type { BrowserDriverRow, BrowserGrantRow, BrowserPromptCountRow, BrowserSessionRow } from "./browser-area-api";
import type { ChangeRequest } from "./browser-area-change";
import {
  profileModeDetail,
  promptCountText,
  SITE_GRANT_SUGGESTION,
  profileModeLabel,
  remainingLabel,
  sessionHeadline,
  hiddenSitesNote,
  shortHash,
  siteRowLabel,
  targetLabel,
  type BrowserAreaDensity,
  type SiteEntry,
  type SiteSections,
} from "./browser-area-model";

type Shared = { density: BrowserAreaDensity; busy: boolean; onChange: (request: ChangeRequest) => void };

const ACTION = "inline-flex min-h-11 items-center justify-center rounded-lg border border-slate-200/70 bg-white px-4 text-sm font-semibold text-brand-dark hover:bg-slate-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40 disabled:opacity-60";

function Section(props: { id: string; title: string; summary: string; children: ReactNode }) {
  return (
    <section aria-labelledby={props.id} className={EXTENSION_PANEL_CLASS}>
      <h2 id={props.id} className="text-base font-semibold text-brand-dark">
        {props.title}
      </h2>
      <p className="mt-1 text-sm text-brand-dark/70">{props.summary}</p>
      <div className="mt-3">{props.children}</div>
    </section>
  );
}

function Empty(props: { children: ReactNode }) {
  return <p className="text-sm text-brand-dark/70">{props.children}</p>;
}

/** Advanced and Developer details, one per line, wrapped so long digests never widen the page. */
function Details(props: { density: BrowserAreaDensity; advanced: Array<[string, string]>; developer: Array<[string, string]> }) {
  const lines = props.density === "simple" ? [] : [...props.advanced, ...(props.density === "developer" ? props.developer : [])];
  if (lines.length === 0) return null;
  return (
    <dl className="mt-2 grid grid-cols-1 gap-x-4 gap-y-1 text-xs text-brand-dark/70 sm:grid-cols-[max-content_1fr]">
      {lines.map(([term, value]) => (
        <div key={term} className="contents">
          <dt className="font-medium">{term}</dt>
          <dd className="break-all font-mono">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function Row(props: { children: ReactNode; action?: ReactNode }) {
  return (
    <li className={`${EXTENSION_ROW_CLASS} flex flex-wrap items-start justify-between gap-3`}>
      <div className="min-w-0 flex-1">{props.children}</div>
      {props.action}
    </li>
  );
}

export function SessionsSection(props: { sessions: BrowserSessionRow[]; density: BrowserAreaDensity }) {
  return (
    <Section id="browser-sessions" title="Browser sessions" summary="Agents driving a browser right now, and which profile they reach.">
      {props.sessions.length === 0 ? (
        <Empty>No agent is driving a browser right now.</Empty>
      ) : (
        <ul className="space-y-2">
          {props.sessions.map((session) => (
            <Row key={session.sessionDigest}>
              <p className="break-words font-medium text-brand-dark">{sessionHeadline(session)}</p>
              <p className="mt-1 flex flex-wrap items-center gap-2 text-sm text-brand-dark/80">
                <span className={`${EXTENSION_CHIP_CLASS} ${session.sharedProfile ? "guard-extensions-tone-attention" : "guard-extensions-tone-safe"}`}>
                  {profileModeLabel(session.profileMode)}
                </span>
                <span>{profileModeDetail(session.profileMode)}</span>
              </p>
              <Details
                density={props.density}
                advanced={[
                  ["First seen", new Date(session.firstSeenUnix * 1000).toLocaleString()],
                  ["Last seen", new Date(session.lastSeenUnix * 1000).toLocaleString()],
                  ["Debugging ports", session.debuggingPorts.length === 0 ? "none" : session.debuggingPorts.join(", ")],
                ]}
                developer={[
                  ["Session", session.sessionDigest],
                  ["Driver identity", session.driverIdentityHash || "none"],
                ]}
              />
            </Row>
          ))}
        </ul>
      )}
    </Section>
  );
}

function SiteList(props: Shared & { entries: SiteEntry[]; actionLabel: string; kind: "forget" }) {
  return (
    <ul className="space-y-2">
      {props.entries.map((entry) => (
        <Row
          key={entry.site}
          action={
            <button type="button" className={ACTION} disabled={props.busy} onClick={() => props.onChange({ kind: props.kind, site: entry.site })} aria-label={`${props.actionLabel} ${entry.site}`}>
              {props.actionLabel}
            </button>
          }
        >
          <p className="break-all font-medium text-brand-dark">{entry.site}</p>
          <ul className="mt-1 space-y-0.5 text-sm text-brand-dark/80">
            {entry.rows.map((row) => (
              <li key={row.decisionId}>
                {siteRowLabel(row)}
                <Details
                  density={props.density}
                  advanced={[
                    ["Agent", row.harness],
                    ["Profile", row.profileMode ?? "any"],
                    ["Expires", row.expiresAt ?? "when you remove it"],
                  ]}
                  developer={[
                    ["Decision", String(row.decisionId)],
                    ["Target", row.target],
                    ["Driver identity", shortHash(row.driverIdentityHash)],
                  ]}
                />
              </li>
            ))}
          </ul>
        </Row>
      ))}
    </ul>
  );
}

export function SitesSection(props: Shared & { sections: SiteSections; promptCounts?: BrowserPromptCountRow[] }) {
  const { allowed, ask, blocked, hiddenAllowed, hiddenBlocked } = props.sections;
  const counts = new Map((props.promptCounts ?? []).map((count) => [count.site, count]));
  const allowNote = hiddenSitesNote(hiddenAllowed, "allow");
  const blockNote = hiddenSitesNote(hiddenBlocked, "block");
  return (
    <Section id="browser-sites" title="Sites" summary="What Guard remembers per site. A block wins over every grant and saved allow.">
      <h3 className="text-sm font-semibold text-brand-dark">Allowed</h3>
      <div className="mt-2">
        {allowed.length > 0 ? <SiteList {...props} entries={allowed} actionLabel="Forget" kind="forget" /> : allowNote === null ? <Empty>No site has a remembered allow.</Empty> : null}
        {allowNote === null ? null : <p className="mt-2 text-sm text-brand-dark/70">{allowNote}</p>}
      </div>
      <h3 className="mt-4 text-sm font-semibold text-brand-dark">Asks</h3>
      <div className="mt-2">
        {ask.length === 0 ? (
          <Empty>Every other site asks before a sensitive action.</Empty>
        ) : (
          <ul className="space-y-2">
            {ask.map((site) => {
              const count = counts.get(site);
              return (
              <Row
                key={site}
                action={
                  <button type="button" className={ACTION} disabled={props.busy} onClick={() => props.onChange({ kind: "block", site })} aria-label={`Block ${site}`}>
                    Block
                  </button>
                }
              >
                <p className="break-all font-medium text-brand-dark">{site}</p>
                <p className="mt-1 text-sm text-brand-dark/70">Open in a session now. Guard asks before sensitive actions here.</p>
                {count === undefined ? null : (
                  <p data-prompt-count={count.raised} className="mt-1 text-sm text-brand-dark/70">
                    {promptCountText(count)}
                  </p>
                )}
                {count?.suggestSiteGrant === true ? (
                  <p data-site-grant-suggestion className="mt-1 text-sm font-medium text-brand-dark">
                    {SITE_GRANT_SUGGESTION}
                  </p>
                ) : null}
              </Row>
              );
            })}
          </ul>
        )}
      </div>
      <h3 className="mt-4 text-sm font-semibold text-brand-dark">Blocked</h3>
      <div className="mt-2">
        {blocked.length > 0 ? <SiteList {...props} entries={blocked} actionLabel="Forget" kind="forget" /> : blockNote === null ? <Empty>No site is blocked.</Empty> : null}
        {blockNote === null ? null : <p className="mt-2 text-sm text-brand-dark/70">{blockNote}</p>}
      </div>
    </Section>
  );
}

export function GrantsSection(props: Shared & { grants: BrowserGrantRow[] }) {
  return (
    <Section id="browser-grants" title="Live grants" summary="Browser actions you allowed for a while. Each ends on its own; revoke one to end it now.">
      {props.grants.length === 0 ? (
        <Empty>No browser grant is live.</Empty>
      ) : (
        <ul className="space-y-2">
          {props.grants.map((grant) => (
            <Row
              key={grant.decisionId}
              action={
                <button type="button" className={ACTION} disabled={props.busy} onClick={() => props.onChange({ kind: "revoke", decisionId: grant.decisionId })} aria-label={`Revoke grant on ${grant.site ?? targetLabel(grant.target)}`}>
                  Revoke
                </button>
              }
            >
              <p className="break-all font-medium text-brand-dark">{grant.site ?? "Site not open in a session"}</p>
              <p className="mt-1 text-sm text-brand-dark/80">
                {targetLabel(grant.target)} · {remainingLabel(grant.remainingSeconds)}
              </p>
              <Details
                density={props.density}
                advanced={[
                  ["Agent", grant.harness],
                  ["Kind of action", grant.category ?? "any routine action"],
                  ["Expires", grant.expiresAt ?? "when you remove it"],
                ]}
                developer={[
                  ["Decision", String(grant.decisionId)],
                  ["Driver identity", shortHash(grant.driverIdentityHash)],
                  ["Server identity", shortHash(grant.serverIdentityHash)],
                ]}
              />
            </Row>
          ))}
        </ul>
      )}
    </Section>
  );
}

export function DriversSection(props: { drivers: BrowserDriverRow[]; density: BrowserAreaDensity }) {
  return (
    <Section id="browser-drivers" title="Installed driver profiles" summary="The browser tools Guard knows how to read. A tool without a profile is reviewed more carefully.">
      {props.drivers.length === 0 ? (
        <Empty>No driver profile is installed.</Empty>
      ) : (
        <ul className="space-y-2">
          {props.drivers.map((driver) => (
            <Row key={driver.id}>
              <p className="font-medium text-brand-dark">{driver.name}</p>
              <p className="mt-1 text-sm text-brand-dark/80">
                {driver.publisherVerified ? `Verified publisher: ${driver.publisherName}` : `Published by ${driver.publisherName || "an unknown publisher"}`} · {driver.toolCount}{" "}
                {driver.toolCount === 1 ? "tool" : "tools"}
              </p>
              <Details
                density={props.density}
                advanced={[
                  ["Trust", driver.trustClass],
                  ["Assumed profile", driver.profileModeDefault],
                ]}
                developer={[
                  ["Profile id", driver.id],
                  ["Profile digest", driver.profileDigest ?? "none"],
                ]}
              />
            </Row>
          ))}
        </ul>
      )}
    </Section>
  );
}

export function ProvidersSection(props: { providers: ProviderSummary[] | null }) {
  const connected = (props.providers ?? []).filter((provider) => provider.state === "connected");
  return (
    <Section id="browser-providers" title="Connected providers" summary="Security providers that add their checks to browser actions.">
      {props.providers === null ? (
        <Empty>Guard could not list providers right now.</Empty>
      ) : connected.length === 0 ? (
        <p className="text-sm text-brand-dark/70">
          No provider is connected.{" "}
          <a href={INTEGRATIONS_HREF} onClick={(event) => followExtensionsLink(event, INTEGRATIONS_HREF)} className="inline-flex min-h-11 items-center font-medium text-brand-blue">
            Open Integrations
          </a>
        </p>
      ) : (
        <ul className="space-y-2">
          {connected.map((provider) => (
            <li key={provider.id}>
              <a
                href={providerHref(provider.id)}
                onClick={(event) => followExtensionsLink(event, providerHref(provider.id))}
                className={`${EXTENSION_ROW_CLASS} flex min-h-11 flex-wrap items-center justify-between gap-3`}
              >
                <span className="font-medium text-brand-dark">{provider.name}</span>
                <span className={`${EXTENSION_CHIP_CLASS} guard-extensions-tone-safe`}>Connected</span>
              </a>
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}
