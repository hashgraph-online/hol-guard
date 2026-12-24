import { useCallback, useEffect, useRef } from "react";
import { ActionButton, Surface } from "./approval-center-primitives";
import { automaticRepairAllowed, claimAutomaticRepair } from "./automatic-protection-repair";
import {
  QUEUE_CONNECTION_NOTE,
  QUEUE_DESKTOP_HANDOFF_DETAIL,
  QUEUE_DESKTOP_HANDOFF_HEADLINE,
  QUEUE_DESKTOP_HANDOFF_INSTRUCTION,
  QUEUE_SESSION_COMMAND_INSTRUCTION,
  QUEUE_SESSION_ERROR_DETAIL,
  QUEUE_SESSION_ERROR_HEADLINE,
  QUEUE_SESSION_ERROR_INSTRUCTION,
  approvalsOpenCommand,
  desktopRequestUrl,
  queueErrorIsUnauthorizedSession,
} from "./queue-connection-copy";
import { requestHandedOffToDesktop } from "./desktop-request-handoff";
import { ServiceRecoveryPanel } from "./service-recovery-panel";

const TRIES_BEFORE_REPAIR = 2;
const QUEUE_REPAIR_SIGNATURE = "queue-connection";

type QueueConnectionErrorProps = {
  message: string;
  requestId?: string | null;
  onRetry?: () => void | Promise<void>;
  onRepair?: () => Promise<void>;
  /** Whether this tab already opened the request in HOL Guard Desktop. */
  handedOffToDesktop?: boolean;
};

export function QueueConnectionError(props: QueueConnectionErrorProps) {
  if (queueErrorIsUnauthorizedSession(props.message)) return <QueueSessionError {...props} />;
  return <QueueConnectionLost {...props} />;
}

/** Guard is down or its queue cannot be read: reconnect, then repair, with nothing to press. */
function QueueConnectionLost({ message, onRetry, onRepair }: QueueConnectionErrorProps) {
  const repairedRef = useRef(false);
  const shownRef = useRef(true);
  useEffect(() => {
    shownRef.current = true;
    return () => {
      shownRef.current = false;
    };
  }, []);
  const reconnect = useCallback(async (failedTries: number) => {
    // Plain tries come first. Repair clears stale approval links and restarts
    // what is stuck, so it runs once, only if Guard has not come back, and
    // never past an approval gate.
    const mayRepair = failedTries >= TRIES_BEFORE_REPAIR && !repairedRef.current && onRepair !== undefined
      && await automaticRepairAllowed();
    // Every open page sees the same outage, and one repair serves them all.
    const repairs = mayRepair && shownRef.current
      && await claimAutomaticRepair(QUEUE_REPAIR_SIGNATURE).catch(() => false);
    // Guard may have come back during these checks, and then nothing needs repair.
    if (!shownRef.current) return;
    if (repairs) {
      repairedRef.current = true;
      try {
        await onRepair();
        return;
      } catch {
        // Guard did not take the repair; the plain try below still counts.
      }
    }
    await onRetry?.();
  }, [onRepair, onRetry]);
  return (
    <ServiceRecoveryPanel
      note={QUEUE_CONNECTION_NOTE}
      reported={message}
      onRetryConnection={onRetry === undefined && onRepair === undefined ? undefined : reconnect}
    />
  );
}

/** Guard runs, but this browser holds no signed session for the queue. */
function QueueSessionError(props: QueueConnectionErrorProps) {
  const desktopUrl = desktopRequestUrl(props.requestId ?? null);
  const openCommand = approvalsOpenCommand(props.requestId ?? null);
  const handedOff =
    desktopUrl !== null && (props.handedOffToDesktop ?? requestHandedOffToDesktop(props.requestId));
  const headline = handedOff ? QUEUE_DESKTOP_HANDOFF_HEADLINE : QUEUE_SESSION_ERROR_HEADLINE;
  const detail = handedOff ? QUEUE_DESKTOP_HANDOFF_DETAIL : QUEUE_SESSION_ERROR_DETAIL;
  const instruction = handedOff ? QUEUE_DESKTOP_HANDOFF_INSTRUCTION : QUEUE_SESSION_ERROR_INSTRUCTION;

  return (
    <div className="space-y-4">
      <Surface tone={handedOff ? "default" : "danger"}>
        <p className="text-sm font-semibold text-brand-purple" role="alert">
          {headline}
        </p>
        <p className="mt-1 text-sm text-brand-purple/80">{detail}</p>
        <p className="mt-2 text-sm text-brand-purple/70">{instruction}</p>
        <div className="mt-4 flex flex-wrap gap-3">
          {desktopUrl !== null && <ActionButton href={desktopUrl}>{handedOff ? "Open in HOL Guard Desktop again" : "Open in HOL Guard Desktop"}</ActionButton>}
          {props.onRetry !== undefined && (
            // The Desktop button leads when it shows, so Retry steps back beside it.
            <ActionButton onClick={() => void props.onRetry?.()} variant={desktopUrl === null ? undefined : "outline"}>
              Retry
            </ActionButton>
          )}
        </div>
        {openCommand !== null && (
          <div className="mt-4 space-y-2">
            <p className="text-sm text-brand-purple/70">{QUEUE_SESSION_COMMAND_INSTRUCTION}</p>
            <code className="block overflow-x-auto rounded-lg border border-brand-purple/30 bg-slate-50 px-3 py-2 font-mono text-sm text-brand-purple select-all">
              {openCommand}
            </code>
          </div>
        )}
      </Surface>
    </div>
  );
}
