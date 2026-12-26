import { useMemo, useState } from "react";
import { HiMiniArrowPath, HiMiniShieldExclamation } from "react-icons/hi2";

import { ActionButton } from "./approval-center-primitives";
import { useGuardAwayNoticeShown } from "./guard-away-context";
import { connectionLostCopy, guardIsUnreachable } from "./home-runtime-error";
import {
  CLI_RESTART_COMMAND,
  getRecoveryCapabilities,
  openRecoveryView,
  recoveryRunsInDesktopWindow,
  resolveDesktopWindowRecoveryInstructions,
  resolveRecoveryInstructions,
  type RecoveryCapabilityState,
  type RecoveryHandoffResult,
  type RecoveryInstallMode,
} from "./service-recovery";
import { RETRIES_BEFORE_HELP, retryStatus, useAutomaticRetry, type AutomaticRetry } from "./use-automatic-retry";

/** Kept on one line, so the option is never split at its dashes. */
const HOME_OPTION = "--guard-home <folder>";

/** One restart step, with the command set apart so one click selects all of it. */
function RestartStep({ text }: { text: string }) {
  const [before, after] = text.split(CLI_RESTART_COMMAND);
  if (after === undefined) return <>{text}</>;
  const [lead, tail] = after.split(HOME_OPTION);
  return (
    <>
      {before}
      <code className="select-all rounded bg-slate-100 px-1.5 py-0.5 text-slate-900">{CLI_RESTART_COMMAND}</code>
      {lead}
      {tail === undefined ? null : <><span className="whitespace-nowrap">{HOME_OPTION}</span>{tail}</>}
    </>
  );
}

export type ServiceRecoveryPanelProps = {
  bridge?: unknown;
  installMode?: RecoveryInstallMode;
  /** One more sentence about what waits on the connection. */
  note?: string;
  /** What Guard last reported, shown with the restart steps. */
  reported?: string;
  /** Failed tries before the panel offers a next step. */
  triesBeforeHelp?: number;
  onOpenRecovery?: () => RecoveryHandoffResult | void | Promise<RecoveryHandoffResult | void>;
  /** Tries to reach Guard again; receives how many tries have already failed. */
  onRetryConnection?: (failedTries: number) => void | Promise<void>;
  /** Retries the parent already runs, for a page that also shows other errors. Replaces `onRetryConnection`. */
  retry?: AutomaticRetry;
};

function fallbackMessage(capability: Extract<RecoveryCapabilityState, { kind: "fallback" }>): string {
  if (capability.reason === "unsupported_protocol") {
    return "This Desktop version does not expose the recovery handoff. Use the local recovery steps below.";
  }
  if (capability.reason === "invalid_bridge") {
    return "The recovery handoff could not be verified. Use the local recovery steps below.";
  }
  return "This browser tab cannot control the local service. Use the local recovery steps below.";
}

function handoffFailureMessage(result: Exclude<RecoveryHandoffResult, { kind: "opened" }>): string {
  if (result.kind === "failed") return result.message;
  if (result.capability.kind === "fallback") return fallbackMessage(result.capability);
  return "The trusted Recovery view is unavailable. Use the local recovery steps below.";
}

/**
 * Shown while the dashboard cannot reach Guard. It reconnects by itself, so it
 * never asks for a retry. After several failed tries it adds the one thing left
 * to do: open recovery where this page can, otherwise the restart steps as text.
 */
export function ServiceRecoveryPanel(props: ServiceRecoveryPanelProps) {
  const capability = useMemo(
    () => getRecoveryCapabilities({ bridge: props.bridge, installMode: props.installMode }),
    [props.bridge, props.installMode],
  );
  // Only the Desktop window carries the native handoff, so a failed one must not say to open Desktop.
  const inDesktopWindow = useMemo(
    () => recoveryRunsInDesktopWindow(capability)
      || (capability.kind === "native" && capability.installMode.startsWith("desktop-")),
    [capability],
  );
  const instructions = useMemo(
    () => inDesktopWindow
      ? resolveDesktopWindowRecoveryInstructions()
      : resolveRecoveryInstructions(capability.installMode),
    [inDesktopWindow, capability.installMode],
  );
  const ownRetry = useAutomaticRetry(props.retry === undefined ? props.onRetryConnection : undefined);
  const retry = props.retry ?? ownRetry;
  const alreadyShown = useGuardAwayNoticeShown();
  const [opening, setOpening] = useState(false);
  const [handoffError, setHandoffError] = useState<string | null>(null);
  const [handoffStatus, setHandoffStatus] = useState<string | null>(null);

  const automatic = props.retry !== undefined || props.onRetryConnection !== undefined;
  const needsHelp = !automatic || retry.failedTries >= (props.triesBeforeHelp ?? RETRIES_BEFORE_HELP);
  const native = capability.kind === "native";
  // Steps replace the button once it has failed, so there is never more than one way on.
  const showSteps = needsHelp && (!native || handoffError !== null);
  const copy = connectionLostCopy(needsHelp);

  const handleOpenRecovery = async () => {
    if (opening) return;
    setOpening(true);
    setHandoffStatus(null);
    try {
      const result = props.onOpenRecovery
        ? await props.onOpenRecovery()
        : await openRecoveryView({ bridge: native ? capability.bridge : props.bridge, installMode: capability.installMode });
      if (result && result.kind !== "opened") {
        setHandoffError(handoffFailureMessage(result));
        return;
      }
      setHandoffStatus("Recovery opened in the trusted native view. Confirm Restart Guard there; this tab did not restart the service.");
    } catch {
      setHandoffError("The trusted Recovery view could not be opened. Use the local recovery steps below.");
    } finally {
      setOpening(false);
    }
  };

  // The notice above the page says it already. This panel only keeps trying.
  if (alreadyShown) return null;
  return (
    <section
      className="rounded-2xl border border-brand-blue/15 bg-brand-blue/[0.03] p-5 sm:p-6"
      aria-labelledby="service-recovery-title"
      data-testid="service-recovery-panel"
    >
      <div className="flex items-start gap-3">
        <span className="mt-0.5 flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-brand-blue/10 text-brand-blue" aria-hidden="true">
          {needsHelp
            ? <HiMiniShieldExclamation className="h-5 w-5" />
            : <HiMiniArrowPath className="h-5 w-5 animate-spin motion-reduce:animate-none" />}
        </span>
        <div className="min-w-0">
          <div aria-live="polite">
            <h2 id="service-recovery-title" className="text-lg font-semibold tracking-tight text-brand-dark">
              {copy.title}
            </h2>
            <p className="mt-1 max-w-2xl text-sm leading-relaxed text-slate-600">{copy.body}</p>
            {props.note ? <p className="mt-1 max-w-2xl text-sm leading-relaxed text-slate-600">{props.note}</p> : null}
          </div>
          {automatic ? (
            <p className="mt-2 text-sm tabular-nums text-slate-600" data-testid="service-recovery-countdown">
              {retryStatus(retry.trying, retry.secondsLeft)}
            </p>
          ) : null}
        </div>
      </div>

      {needsHelp && !showSteps ? (
        <div className="mt-5">
          <ActionButton onClick={() => void handleOpenRecovery()} disabled={opening} data-testid="service-recovery-open">
            {opening ? "Opening recovery…" : "Open recovery"}
          </ActionButton>
        </div>
      ) : null}
      {handoffStatus ? (
        <p className="mt-4 text-sm text-slate-700" role="status">{handoffStatus}</p>
      ) : null}
      {handoffError ? (
        <p className="mt-4 text-sm text-slate-700" role="alert">{handoffError}</p>
      ) : null}

      {showSteps ? (
        <div className="mt-5" data-testid="service-recovery-instructions">
          <h3 className="text-sm font-semibold text-brand-dark">{instructions.title}</h3>
          <ol className="mt-2 max-w-2xl list-decimal space-y-2 break-words pl-5 text-sm text-slate-700">
            {instructions.steps.map((step) => <li key={step}><RestartStep text={step} /></li>)}
          </ol>
          {instructions.command ? (
            <code className="mt-4 block max-w-2xl select-all overflow-x-auto rounded-lg bg-slate-950 px-3 py-2 text-xs text-slate-100" data-testid="service-recovery-command">
              {instructions.command}
            </code>
          ) : null}
          {props.reported && !guardIsUnreachable(props.reported) ? <p className="mt-3 break-words text-xs text-slate-600">Guard reported: {props.reported}</p> : null}
        </div>
      ) : null}
    </section>
  );
}
