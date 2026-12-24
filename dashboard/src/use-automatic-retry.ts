import { useCallback, useEffect, useRef, useState } from "react";

const RETRY_DELAYS_SECONDS = [2, 4, 8, 15, 30];

/** Failed tries after which a page stops only waiting and offers a next step. */
export const RETRIES_BEFORE_HELP = 3;

/** A try that has not answered by now counts as failed, so one hung request never stops the loop. */
const TRY_TIMEOUT_MS = 10_000;

export function retryDelaySeconds(failedTries: number): number {
  const index = Math.min(Math.max(failedTries, 0), RETRY_DELAYS_SECONDS.length - 1);
  return RETRY_DELAYS_SECONDS[index];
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
 */
export function useAutomaticRetry(
  attempt: ((failedTries: number) => void | Promise<void>) | undefined,
): AutomaticRetry {
  const [failedTries, setFailedTries] = useState(0);
  const [secondsLeft, setSecondsLeft] = useState(retryDelaySeconds(0));
  const [trying, setTrying] = useState(false);
  const attemptRef = useRef(attempt);
  const failedTriesRef = useRef(0);
  const runningRef = useRef(false);
  const mountedRef = useRef(true);
  attemptRef.current = attempt;

  const tryNow = useCallback(() => {
    const run = attemptRef.current;
    if (run === undefined || runningRef.current) return;
    runningRef.current = true;
    setTrying(true);
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<void>((resolve) => {
      timer = setTimeout(resolve, TRY_TIMEOUT_MS);
    });
    void Promise.race([Promise.resolve().then(() => run(failedTriesRef.current)), timeout])
      .catch(() => undefined)
      .finally(() => {
        clearTimeout(timer);
        runningRef.current = false;
        if (!mountedRef.current) return;
        failedTriesRef.current += 1;
        setFailedTries(failedTriesRef.current);
        setSecondsLeft(retryDelaySeconds(failedTriesRef.current));
        setTrying(false);
      });
  }, []);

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
