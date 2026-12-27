import {
  HiMiniClock,
  HiMiniKey,
  HiMiniQuestionMarkCircle,
  HiMiniShieldCheck,
  HiMiniSignal,
  HiMiniUserCircle,
  HiMiniWindow,
} from "react-icons/hi2";

import { browserConnectPath } from "../browser-connect/browser-connect-api";
import { commitDashboardLocation } from "../dashboard-location";
import { guardAwareHref } from "../guard-api";
import type { BrowserGrantRow, BrowserProfileMode, BrowserSessionRow } from "./browser-area-api";
import type { ChangeRequest } from "./browser-area-change";
import {
  profileModeDetail,
  profileModeLabel,
  remainingLabel,
  sessionHeadline,
  shortHash,
  targetLabel,
  type BrowserAreaDensity,
} from "./browser-area-model";
import { DriverPins } from "./browser-area-pins";
import { DriverRestarts } from "./browser-area-restarts";
import { DriverUpdates } from "./browser-area-updates";
import { ACTION, Details, Empty, Identifier, Row, RowList, Section, type TileTone } from "./browser-area-rows";

type Shared = { density: BrowserAreaDensity; busy: boolean; onChange: (request: ChangeRequest) => void };

const PROFILE_VISUAL: Record<BrowserProfileMode, { icon: typeof HiMiniShieldCheck; tone: TileTone }> = {
  isolated: { icon: HiMiniShieldCheck, tone: "safe" },
  dedicated: { icon: HiMiniUserCircle, tone: "safe" },
  shared: { icon: HiMiniUserCircle, tone: "attention" },
  "remote-debugging": { icon: HiMiniSignal, tone: "attention" },
  unknown: { icon: HiMiniQuestionMarkCircle, tone: "attention" },
};

/** Live browser sessions: who is driving, on which page, and how much of the person's own browser is in reach. */
export function SessionsSection(props: { sessions: BrowserSessionRow[]; density: BrowserAreaDensity }) {
  return (
    <Section
      id="browser-sessions"
      icon={HiMiniWindow}
      title="Browser sessions"
      summary="Agents driving a browser right now, and which profile they reach."
      count={props.sessions.length}
    >
      {props.sessions.length === 0 ? (
        <Empty icon={HiMiniWindow}>No agent is driving a browser right now.</Empty>
      ) : (
        <RowList>
          {props.sessions.map((session) => {
            const visual = PROFILE_VISUAL[session.profileMode];
            return (
              <Row key={session.sessionDigest} icon={visual.icon} tone={visual.tone}>
                <p className="break-words font-medium text-brand-dark">{sessionHeadline(session)}</p>
                <p className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-sm text-brand-dark/75">
                  <span className={`font-semibold ${visual.tone === "attention" ? "text-brand-attention-text" : "text-brand-green-text"}`}>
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
            );
          })}
        </RowList>
      )}
      <DriverRestarts />
      <DriverPins />
      <DriverUpdates />
      <ConnectDriverLink />
    </Section>
  );
}

/** Opens the driver connect page, where Guard previews the MCP entry and writes it after one confirmation. */
function ConnectDriverLink() {
  const path = browserConnectPath({ driver: "browser.playwright-mcp", harness: "claude-code" });
  return (
    <p className="mt-4 text-sm text-brand-dark/75">
      Need browser tools in an AI tool?{" "}
      <a
        href={typeof window === "undefined" ? path : guardAwareHref(path)}
        className="font-semibold text-brand-blue underline-offset-2 hover:underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand-blue"
        onClick={(event) => {
          if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) return;
          event.preventDefault();
          commitDashboardLocation(guardAwareHref(path));
        }}
      >Connect a driver</a>
    </p>
  );
}

/** Browser actions the person allowed for a while. Each ends on its own; revoking ends one now. */
export function GrantsSection(props: Shared & { grants: BrowserGrantRow[] }) {
  return (
    <Section
      id="browser-grants"
      icon={HiMiniKey}
      title="Live grants"
      summary="Browser actions you allowed for a while. Each ends on its own; revoke one to end it now."
      count={props.grants.length}
    >
      {props.grants.length === 0 ? (
        <Empty icon={HiMiniClock}>No browser grant is live.</Empty>
      ) : (
        <RowList>
          {props.grants.map((grant) => (
            <Row
              key={grant.decisionId}
              icon={HiMiniClock}
              tone="brand"
              action={
                <button
                  type="button"
                  className={ACTION}
                  disabled={props.busy}
                  onClick={() => props.onChange({ kind: "revoke", decisionId: grant.decisionId })}
                  aria-label={`Revoke grant on ${grant.site ?? targetLabel(grant.target)}`}
                >
                  {grant.staleDays === null ? "Revoke" : "Remove"}
                </button>
              }
            >
              {grant.site === null ? <p className="font-medium text-brand-dark">Site not open in a session</p> : <Identifier>{grant.site}</Identifier>}
              <p className="mt-1 text-sm text-brand-dark/75">
                {targetLabel(grant.target)} · <span className="font-medium tabular-nums text-brand-dark">{remainingLabel(grant.remainingSeconds)}</span>
              </p>
              {grant.staleDays === null ? null : (
                <p className="mt-1 text-sm font-medium text-brand-attention-text">Not used for {grant.staleDays} days. Remove?</p>
              )}
              <Details
                density={props.density}
                advanced={[
                  ["Agent", grant.harness],
                  ["Kind of action", grant.category ?? "any routine action"],
                  ["Last used", grant.lastUsedUnix === null ? "no use recorded" : new Date(grant.lastUsedUnix * 1000).toLocaleString()],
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
        </RowList>
      )}
    </Section>
  );
}
