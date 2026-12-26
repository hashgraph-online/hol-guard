import { HiMiniCheckCircle, HiMiniGlobeAlt, HiMiniNoSymbol, HiMiniQuestionMarkCircle } from "react-icons/hi2";

import type { BrowserPromptCountRow } from "./browser-area-api";
import type { ChangeRequest } from "./browser-area-change";
import {
  hiddenSitesNote,
  promptCountText,
  shortHash,
  SITE_GRANT_SUGGESTION,
  siteRowLabel,
  type BrowserAreaDensity,
  type SiteEntry,
  type SiteSections,
} from "./browser-area-model";
import { ACTION, Details, Empty, Group, Identifier, Row, RowList, Section } from "./browser-area-rows";

type Shared = { density: BrowserAreaDensity; busy: boolean; onChange: (request: ChangeRequest) => void };

function SiteList(props: Shared & { entries: SiteEntry[]; tone: "safe" | "neutral"; icon: typeof HiMiniCheckCircle }) {
  return (
    <RowList>
      {props.entries.map((entry) => (
        <Row
          key={entry.site}
          icon={props.icon}
          tone={props.tone}
          action={
            <button
              type="button"
              className={ACTION}
              disabled={props.busy}
              onClick={() => props.onChange({ kind: "forget", site: entry.site })}
              aria-label={`Forget ${entry.site}`}
            >
              Forget
            </button>
          }
        >
          <Identifier>{entry.site}</Identifier>
          <ul className="mt-1 space-y-0.5 text-sm text-brand-dark/75">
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
    </RowList>
  );
}

/** What Guard remembers per site, in the three states a person can reason about: allowed, asks, blocked. */
export function SitesSection(props: Shared & { sections: SiteSections; promptCounts?: BrowserPromptCountRow[] }) {
  const { allowed, ask, blocked, hiddenAllowed, hiddenBlocked } = props.sections;
  const counts = new Map((props.promptCounts ?? []).map((count) => [count.site, count]));
  const allowNote = hiddenSitesNote(hiddenAllowed, "allow");
  const blockNote = hiddenSitesNote(hiddenBlocked, "block");
  return (
    <Section
      id="browser-sites"
      icon={HiMiniGlobeAlt}
      title="Sites"
      summary="What Guard remembers per site. A block wins over every grant and saved allow."
    >
      <Group icon={HiMiniCheckCircle} tone="safe" title="Allowed" count={allowed.length}>
        {allowed.length > 0 ? (
          <SiteList {...props} entries={allowed} tone="safe" icon={HiMiniCheckCircle} />
        ) : allowNote === null ? (
          <Empty icon={HiMiniCheckCircle}>No site has a remembered allow.</Empty>
        ) : null}
        {allowNote === null ? null : <p className="mt-2 text-sm text-brand-dark/70">{allowNote}</p>}
      </Group>
      <Group icon={HiMiniQuestionMarkCircle} tone="attention" title="Asks" count={ask.length}>
        {ask.length === 0 ? (
          <Empty icon={HiMiniQuestionMarkCircle}>Every other site asks before a sensitive action.</Empty>
        ) : (
          <RowList>
            {ask.map((site) => {
              const count = counts.get(site);
              return (
                <Row
                  key={site}
                  icon={HiMiniQuestionMarkCircle}
                  tone="attention"
                  action={
                    <button
                      type="button"
                      className={ACTION}
                      disabled={props.busy}
                      onClick={() => props.onChange({ kind: "block", site })}
                      aria-label={`Block ${site}`}
                    >
                      Block
                    </button>
                  }
                >
                  <Identifier>{site}</Identifier>
                  <p className="mt-1 text-sm text-brand-dark/75">Open in a session now. Guard asks before sensitive actions here.</p>
                  {count === undefined ? null : (
                    <p data-prompt-count={count.raised} className="mt-1 text-sm text-brand-dark/75">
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
          </RowList>
        )}
      </Group>
      <Group icon={HiMiniNoSymbol} tone="neutral" title="Blocked" count={blocked.length}>
        {blocked.length > 0 ? (
          <SiteList {...props} entries={blocked} tone="neutral" icon={HiMiniNoSymbol} />
        ) : blockNote === null ? (
          <Empty icon={HiMiniNoSymbol}>No site is blocked.</Empty>
        ) : null}
        {blockNote === null ? null : <p className="mt-2 text-sm text-brand-dark/70">{blockNote}</p>}
      </Group>
    </Section>
  );
}
