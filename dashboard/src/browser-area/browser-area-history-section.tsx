import { HiMiniClock, HiMiniComputerDesktop, HiMiniDocumentText, HiMiniExclamationTriangle } from "react-icons/hi2";

import { LoggedActionPanel } from "../logged-action-panel";
import type { ChangeRequest } from "./browser-area-change";
import { browserErrorMessage } from "./browser-area-model";
import type { BrowserHistory, BrowserHistoryRow, BrowserHistoryStep } from "./browser-area-history";
import { browserKindLabel } from "./browser-area-live-strip";
import { ACTION, Empty, Row, RowList, Section } from "./browser-area-rows";

/** The most sessions shown as rows. The text to copy holds every one Guard listed. */
const SHOWN = 10;

function stepText(entry: BrowserHistoryStep): string {
  return `${entry.step} ${entry.site ?? "a page with no known site"}, ${entry.times} ${entry.times === 1 ? "time" : "times"}`;
}

function historyBrowserLabel(row: BrowserHistoryRow): string {
  return row.provider === null ? browserKindLabel(row.browser) : `Browser at ${row.provider}`;
}

/** The whole history as plain text, for the person to copy. Times are in UTC, so the text reads the same anywhere. */
export function historyText({ rows, older }: BrowserHistory): string {
  const utc = (unix: number) => `${new Date(unix * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC`;
  const listed = rows.map((row) =>
    [
      `${utc(row.firstUnix)} to ${utc(row.lastUnix)}, ${row.harness}, ${historyBrowserLabel(row)}`,
      row.summary,
      ...row.steps.map((entry) => `- ${stepText(entry)}`),
    ].join("\n"),
  );
  return (older > 0 ? [...listed, unlistedText(older)] : listed).join("\n\n");
}

/** Sessions Guard keeps but its answer leaves out. */
function unlistedText(older: number): string {
  return `${older} older ${older === 1 ? "session is" : "sessions are"} kept but not listed.`;
}

type Changes = { busy: boolean; onChange: (request: ChangeRequest) => void };

/** What agents did in a browser over the last 30 days, one line per session. */
export function HistorySection(props: Changes & { history: BrowserHistory | null; loadError: string | null }) {
  const rows = props.history?.rows ?? [];
  const older = props.history?.older ?? 0;
  const more = rows.length - SHOWN;
  const forget = (
    <button type="button" className={ACTION} disabled={props.busy} onClick={() => props.onChange({ kind: "history" })}>
      Forget this history
    </button>
  );
  return (
    <Section
      id="browser-history"
      icon={HiMiniDocumentText}
      title="Recent sessions"
      summary="Sites, steps, counts and times, kept on this computer for 30 days. Guard keeps no page text and nothing that was typed."
      count={rows.length + older}
    >
      {props.history === null ? (
        <>
          <Empty icon={HiMiniExclamationTriangle}>
            Guard could not load the recent sessions. {browserErrorMessage(props.loadError ?? "browser_request_failed")}
          </Empty>
          <div className="mt-4">{forget}</div>
        </>
      ) : rows.length === 0 && older === 0 ? (
        <Empty icon={HiMiniClock}>No agent used a browser in the last 30 days.</Empty>
      ) : (
        <>
          <RowList>
            {rows.slice(0, SHOWN).map((row) => (
              <Row key={row.session} icon={HiMiniClock}>
                <p className="break-words font-medium text-brand-dark">{row.summary}</p>
                <p className="mt-1 text-sm text-brand-dark/75">
                  {row.harness} · {historyBrowserLabel(row)} · {new Date(row.lastUnix * 1000).toLocaleString()}
                </p>
              </Row>
            ))}
          </RowList>
          {more > 0 ? (
            <p className="mt-3 text-sm text-brand-dark/75">
              {more} older {more === 1 ? "session is" : "sessions are"} in the text below.
            </p>
          ) : null}
          {older > 0 ? <p className="mt-3 text-sm text-brand-dark/75">{unlistedText(older)}</p> : null}
          <div className="mt-4 space-y-3">
            <LoggedActionPanel
              label="History as text"
              text={historyText(props.history)}
              copyAriaLabel="Copy the browser history to clipboard"
              expandAriaLabel="Expand the browser history"
              collapseAriaLabel="Collapse the browser history"
            />
            {forget}
          </div>
        </>
      )}
    </Section>
  );
}

/** One step that removes what Guard remembers of browser use on this computer. */
export function ForgetDeviceSection(props: Changes) {
  return (
    <Section
      id="browser-forget-device"
      icon={HiMiniComputerDesktop}
      title="Forget this device"
      summary="Removes every live grant, the recent sessions, and every connected browser provider with its key. Blocked sites and saved browser passwords stay."
    >
      <button type="button" className={ACTION} disabled={props.busy} onClick={() => props.onChange({ kind: "device" })}>
        Forget this device
      </button>
    </Section>
  );
}
