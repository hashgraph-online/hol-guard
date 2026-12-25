import { queueErrorIsUnauthorizedSession } from "./queue-connection-copy";

export type RuntimeErrorKind = "session" | "daemon";

/** Whether this window lost its signed session or Guard stopped answering. */
export function runtimeErrorKind(message: string): RuntimeErrorKind {
  return queueErrorIsUnauthorizedSession(message) ? "session" : "daemon";
}

/** Whether a browser's own fetch error says that nothing answered at all. Each engine words it its own way. */
export function guardIsUnreachable(message: string): boolean {
  return /^(?:failed to fetch|load failed|networkerror when attempting to fetch resource)\.?$/i.test(message.trim());
}

export function connectionLostCopy(needsHelp: boolean): { title: string; body: string } {
  return needsHelp
    ? {
        title: "We can't connect to Guard.",
        body: "This page keeps trying on its own. If Guard does not come back, restart it. Your protection settings do not change.",
      }
    : {
        title: "Reconnecting to Guard",
        body: "This page reconnects on its own when Guard answers. You don't need to do anything.",
      };
}

export function sessionLostCopy(reconnecting: boolean): { title: string; body: string } {
  return reconnecting
    ? {
        title: "Signing this window back in",
        body: "Guard is still running on this device. You don't need to do anything.",
      }
    : {
        title: "This window needs a signed session",
        body: "Guard is still running on this device. Reconnect this window to see your protection again.",
      };
}
