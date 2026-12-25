import { useCallback, useEffect, useRef, useState } from "react";

const RETRY_DELAYS_SECONDS = [2, 4, 8, 10];

/** Failed tries after which a page stops only waiting and offers a next step. */
export const RETRIES_BEFORE_HELP = 3;

/** A try that has not answered by now counts as failed, so one hung request never stops the loop. */
const TRY_TIMEOUT_MS = 10_000;

/** The work may still be running, unlike after any other failure. */
export class DeadlineError extends Error {
  constructor() {
    super("Guard did not answer in time.");
    this.name = "DeadlineError";
  }
}

/** Fails once `ms` have passed. The work itself goes on, so a late answer must still be checked for age. */
export async function withDeadline<T>(work: Promise<T>, ms = TRY_TIMEOUT_MS): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new DeadlineError()), ms);
  });
  try {
    return await Promise.race([work, deadline]);
  } finally {
    clearTimeout(timer);
  }
}

export function retryDelaySeconds(failedTries: number): number {
  const index = Math.min(Math.max(failedTries, 0), RETRY_DELAYS_SECONDS.length - 1);
  return RETRY_DELAYS_SECONDS[index];
}

/** The delay counts from the start of a try, so a request that hangs does not also cost a full wait. */
export function waitAfterTry(failedTries: number, tryTookMs: number): number {
  return Math.max(RETRY_DELAYS_SECONDS[0], retryDelaySeconds(failedTries) - Math.floor(tryTookMs / 1000));
}

/**
 * Keeps answers in the order their requests started. A slow request can answer
 * after a newer one did, and what it says is then out of date.
 */
export function createAnswerOrder() {
  let started = 0;
  let newest = 0;
  return {
    /** Call before a request; the result says whether its answer may still be shown. */
    begin(): () => boolean {
      const turn = ++started;
      return () => {
        if (turn < newest) return false;
        newest = turn;
        return true;
      };
    },
  };
}

export function retryStatus(trying: boolean, secondsLeft: number): string {
  if (trying || secondsLeft <= 0) return "Trying now…";
  return `Trying again in ${secondsLeft} ${secondsLeft === 1 ? "second" : "seconds"}.`;
}

export type AutomaticRetry = {
  failedTries: number;
  secondsLeft: number;
  trying: boolean;
  tryNow: () => void;
};

/**
 * Runs `attempt` on a growing delay for as long as the component is shown.
 * The caller stops showing it once the connection is back. It waits while the
 * page is hidden and tries at once when the page or the network returns.
 * `soon` keeps every wait at the shortest delay, for a state that ends within seconds.
 */
export function useAutomaticRetry(
  attempt: ((failedTries: number) => void | Promise<void>) | undefined,
  options: { soon?: boolean } = {},
): AutomaticRetry {
  const soon = options.soon === true;
  const [failedTries, setFailedTries] = useState(0);
  const [secondsLeft, setSecondsLeft] = useState(retryDelaySeconds(0));
  const [trying, setTrying] = useState(false);
  const attemptRef = useRef(attempt);
  const failedTriesRef = useRef(0);
  const runningRef = useRef(false);
  const mountedRef = useRef(true);
  const soonRef = useRef(soon);
  attemptRef.current = attempt;
  soonRef.current = soon;

  const tryNow = useCallback(() => {
    const run = attemptRef.current;
    if (run === undefined || runningRef.current) return;
    runningRef.current = true;
    const startedAt = Date.now();
    setTrying(true);
    void withDeadline(Promise.resolve().then(() => run(failedTriesRef.current)))
      .catch(() => undefined)
      .finally(() => {
        runningRef.current = false;
        if (!mountedRef.current) return;
        failedTriesRef.current += 1;
        setFailedTries(failedTriesRef.current);
        setSecondsLeft(waitAfterTry(soonRef.current ? 0 : failedTriesRef.current, Date.now() - startedAt));
        setTrying(false);
      });
  }, []);

  // A long wait chosen before Guard answered again would outlast the short state.
  useEffect(() => {
    if (soon) setSecondsLeft((seconds) => Math.min(seconds, retryDelaySeconds(0)));
  }, [soon]);

  const automatic = attempt !== undefined;
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (!automatic || trying) return undefined;
    if (secondsLeft <= 0) {
      tryNow();
      return undefined;
    }
    const timer = setInterval(() => {
      if (document.visibilityState !== "hidden") setSecondsLeft((seconds) => seconds - 1);
    }, 1000);
    return () => clearInterval(timer);
  }, [automatic, secondsLeft, tryNow, trying]);

  useEffect(() => {
    if (!automatic) return undefined;
    const handleReturn = () => {
      if (document.visibilityState !== "hidden") tryNow();
    };
    document.addEventListener("visibilitychange", handleReturn);
    window.addEventListener("online", handleReturn);
    return () => {
      document.removeEventListener("visibilitychange", handleReturn);
      window.removeEventListener("online", handleReturn);
    };
  }, [automatic, tryNow]);

  return { failedTries, secondsLeft, trying, tryNow };
}
