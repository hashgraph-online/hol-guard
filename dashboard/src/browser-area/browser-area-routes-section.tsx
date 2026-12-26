import {
  HiMiniClipboard,
  HiMiniClipboardDocumentCheck,
  HiMiniClock,
  HiMiniExclamationTriangle,
  HiMiniGlobeAlt,
  HiMiniMinusCircle,
  HiMiniShieldCheck,
  HiMiniShieldExclamation,
} from "react-icons/hi2";

import { useCopyFeedbackTimeout } from "../use-copy-feedback-timeout";
import type { BrowserAreaDensity } from "./browser-area-model";
import { ACTION, Details, Empty, Row, RowList, Section, type TileTone } from "./browser-area-rows";
import { lastAnswered, routeStateLabel, type BrowserRouteRow, type BrowserRoutesRead, type BrowserRouteState } from "./browser-area-routes";

const VISUAL: Record<BrowserRouteState, { icon: typeof HiMiniShieldCheck; tone: TileTone; text: string }> = {
  protected: { icon: HiMiniShieldCheck, tone: "safe", text: "text-brand-green-text" },
  ready: { icon: HiMiniClock, tone: "neutral", text: "text-brand-dark/75" },
  not_protected: { icon: HiMiniShieldExclamation, tone: "attention", text: "text-brand-attention-text" },
  off: { icon: HiMiniMinusCircle, tone: "neutral", text: "text-brand-dark/75" },
};

/** The one step that fixes a route. A step in a terminal is copied, because a page cannot run it. */
function FixStep(props: { fix: NonNullable<BrowserRouteRow["fix"]> }) {
  const { copied, flashCopied, resetCopied } = useCopyFeedbackTimeout(2000);
  const { label, command } = props.fix;
  if (command === null) return <p className="mt-1 max-w-prose text-sm font-medium text-brand-dark">{label}.</p>;
  const copy = () => {
    void navigator.clipboard?.writeText(command).then(flashCopied, resetCopied);
  };
  const Icon = copied ? HiMiniClipboardDocumentCheck : HiMiniClipboard;
  return (
    <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-2">
      <code className="break-all rounded-md bg-slate-100 px-2 py-1 font-mono text-sm text-brand-dark">{command}</code>
      <button type="button" className={ACTION} onClick={copy} aria-label={`${label}: copy the command`}>
        <Icon className="size-4" aria-hidden="true" />
        <span aria-live="polite">{copied ? "Copied" : "Copy command"}</span>
      </button>
    </div>
  );
}

/** Every browser the AI tools on this device can drive, and whether Guard answers for it. */
export function RoutesSection(props: { read: BrowserRoutesRead; density: BrowserAreaDensity }) {
  if (props.read === null) return null;
  const status = "status" in props.read ? props.read.status : null;
  const nothingListed = status !== null && status.routes.length === 0;
  // With no browser to list, only a status that needs a step is worth a section.
  if (nothingListed && status.state !== "attention" && status.state !== "stopped") return null;
  return (
    <Section
      id="browser-routes"
      icon={HiMiniGlobeAlt}
      title="Browsers your AI tools use"
      summary={status === null ? "Guard could not check which browsers it protects." : status.headline}
      count={nothingListed ? undefined : status?.routes.length}
    >
      {status === null ? (
        <Empty icon={HiMiniExclamationTriangle}>Guard could not read its browser status. Reload to try again.</Empty>
      ) : nothingListed ? (
        <Empty icon={HiMiniExclamationTriangle}>Run hol-guard doctor to find out why.</Empty>
      ) : (
        <RowList>
          {status.routes.map((row) => {
            const visual = VISUAL[row.state];
            return (
              <Row key={`${row.harness}:${row.driver}`} icon={visual.icon} tone={visual.tone}>
                <p className="break-words font-medium text-brand-dark">
                  {row.driverName} in {row.harnessName}
                </p>
                <p className={`mt-1 text-sm font-semibold ${visual.text}`}>{routeStateLabel(row)}</p>
                {row.reason === null ? null : <p className="mt-1 max-w-prose text-sm text-brand-dark/75">{row.reason}</p>}
                {row.fix === null ? null : <FixStep fix={row.fix} />}
                <Details
                  density={props.density}
                  advanced={[
                    ["Last answered by Guard", lastAnswered(row)],
                    ...(row.version === null ? [] : [["Guard version that answered", row.version] as [string, string]]),
                  ]}
                  developer={[["Driver", row.driver], ["AI tool", row.harness]]}
                />
              </Row>
            );
          })}
        </RowList>
      )}
    </Section>
  );
}
