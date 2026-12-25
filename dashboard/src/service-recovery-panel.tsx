import { useMemo, useState } from "react";
import { HiMiniArrowPath, HiMiniChevronDown, HiMiniClipboardDocument, HiMiniShieldExclamation } from "react-icons/hi2";

import { ActionButton } from "./approval-center-primitives";
import { connectionLostCopy } from "./home-runtime-error";
import {
  DESKTOP_WINDOW_RECOVERY_MESSAGE,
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
 * Shown while the dashboard cannot reach Guard. It reconnects by itself and
 * stays free of buttons until several tries have failed; then it offers one
 * action, and opens the restart steps when this page cannot start recovery.
 */
export function ServiceRecoveryPanel(props: ServiceRecoveryPanelProps) {
  const capability = useMemo(
    () => getRecoveryCapabilities({ bridge: props.bridge, installMode: props.installMode }),
    [props.bridge, props.installMode],
  );
  const inDesktopWindow = useMemo(() => recoveryRunsInDesktopWindow(capability), [capability]);
  const instructions = useMemo(
    () => inDesktopWindow
      ? resolveDesktopWindowRecoveryInstructions()
      : resolveRecoveryInstructions(capability.installMode),
    [inDesktopWindow, capability.installMode],
  );
  const ownRetry = useAutomaticRetry(props.retry === undefined ? props.onRetryConnection : undefined);
  const retry = props.retry ?? ownRetry;
  const [stepsChoice, setStepsChoice] = useState<boolean | null>(null);
  const [opening, setOpening] = useState(false);
  const [handoffError, setHandoffError] = useState<string | null>(null);
  const [handoffStatus, setHandoffStatus] = useState<string | null>(null);
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");

  const automatic = props.retry !== undefined || props.onRetryConnection !== undefined;
  const needsHelp = !automatic || retry.failedTries >= (props.triesBeforeHelp ?? RETRIES_BEFORE_HELP);
  const native = capability.kind === "native";
  const stepsOpen = stepsChoice ?? (handoffError !== null || (needsHelp && !native));
  const copy = connectionLostCopy(needsHelp);

  // The message points at the steps, so it opens them even after someone closed them.
  const reportHandoffFailure = (message: string) => {
    setHandoffError(message);
    setStepsChoice(null);
  };

  const handleOpenRecovery = async () => {
    if (opening) return;
    setOpening(true);
    setHandoffError(null);
    setHandoffStatus(null);
    try {
      const result = props.onOpenRecovery
        ? await props.onOpenRecovery()
        : await openRecoveryView({ bridge: native ? capability.bridge : props.bridge, installMode: capability.installMode });
      if (result && result.kind !== "opened") {
        reportHandoffFailure(handoffFailureMessage(result));
        return;
      }
      setHandoffStatus("Recovery opened in the trusted native view. Confirm Restart Guard there; this tab did not restart the service.");
    } catch {
      reportHandoffFailure("The trusted Recovery view could not be opened. Use the local recovery steps below.");
    } finally {
      setOpening(false);
    }
  };

  const handleCopyCommand = async () => {
    if (!instructions.command) return;
    try {
      await navigator.clipboard.writeText(instructions.command);
      setCopyState("copied");
    } catch {
      setCopyState("failed");
    }
  };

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

      {needsHelp && (native || automatic) ? (
        <div className="mt-5">
          {native ? (
            <ActionButton onClick={() => void handleOpenRecovery()} disabled={opening} data-testid="service-recovery-open">
              {opening ? "Opening recovery…" : "Open recovery"}
            </ActionButton>
          ) : (
            <ActionButton variant="outline" onClick={retry.tryNow} disabled={retry.trying} data-testid="service-recovery-retry">
              Try now
            </ActionButton>
          )}
        </div>
      ) : null}
      {handoffStatus ? (
        <p className="mt-4 text-sm text-slate-700" role="status">{handoffStatus}</p>
      ) : null}
      {handoffError ? (
        <p className="mt-4 text-sm text-slate-700" role="alert">{handoffError}</p>
      ) : null}

      <div className="mt-4">
        <button
          type="button"
          onClick={() => setStepsChoice(!stepsOpen)}
          aria-expanded={stepsOpen}
          aria-controls="service-recovery-steps"
          data-testid="service-recovery-steps-toggle"
          className="inline-flex min-h-8 items-center gap-1 text-sm font-medium text-brand-primary hover:underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2"
        >
          Restart steps
          <HiMiniChevronDown className={`h-4 w-4 transition-transform ${stepsOpen ? "rotate-180" : ""}`} aria-hidden="true" />
        </button>
        <div id="service-recovery-steps" hidden={!stepsOpen} data-testid="service-recovery-instructions">
          <h3 className="mt-2 text-sm font-semibold text-brand-dark">{instructions.title}</h3>
          {capability.kind === "fallback" ? (
            <p className="mt-1 max-w-2xl text-sm leading-relaxed text-slate-600" data-testid="service-recovery-fallback">
              {inDesktopWindow ? DESKTOP_WINDOW_RECOVERY_MESSAGE : fallbackMessage(capability)}
            </p>
          ) : null}
          <p className="mt-1 max-w-2xl text-sm leading-relaxed text-slate-600">{instructions.body}</p>
          <ol className="mt-3 max-w-2xl list-decimal space-y-2 pl-5 text-sm text-slate-700">
            {instructions.steps.map((step) => <li key={step}>{step}</li>)}
          </ol>
          {instructions.command ? (
            <div className="mt-4 flex max-w-2xl items-center gap-2">
              <code className="min-w-0 flex-1 overflow-x-auto rounded-lg bg-slate-950 px-3 py-2 text-xs text-slate-100" data-testid="service-recovery-command">
                {instructions.command}
              </code>
              <ActionButton variant="outline" onClick={() => void handleCopyCommand()} aria-label="Copy command">
                <HiMiniClipboardDocument className="h-4 w-4" aria-hidden="true" />
              </ActionButton>
            </div>
          ) : null}
          {copyState === "copied" ? <p className="mt-2 text-xs text-emerald-700" role="status">Recovery command copied.</p> : null}
          {copyState === "failed" ? <p className="mt-2 text-xs text-slate-700" role="status">Copy was unavailable. Select the command above instead.</p> : null}
          {props.reported ? <p className="mt-3 break-words text-xs text-slate-500">Guard reported: {props.reported}</p> : null}
        </div>
      </div>
    </section>
  );
}
