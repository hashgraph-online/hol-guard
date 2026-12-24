import { useCallback, useEffect, useRef, useState } from "react";
import { createAnswerOrder, RETRIES_BEFORE_HELP, retryDelaySeconds, withDeadline } from "./use-automatic-retry";

/** A read that has not answered by now is cancelled and counts as failed, so a hung request never stops the loop. */
const READ_TIMEOUT_MS = 30_000;

type Wait = (task: () => void, ms: number) => () => void;
const timeouts: Wait = (task, ms) => {
  const id = setTimeout(task, ms);
  return () => clearTimeout(id);
};

/** Why a read failed, in words a person can act on. A browser reports every lost connection as a TypeError. */
export function failureReason(error: unknown): string {
  if (error instanceof Error && !(error instanceof TypeError) && error.message) return error.message;
  return "Guard did not answer.";
}

/**
 * Reads until the returned stop is called: again every `everyMs` when that is
 * set, and on a growing delay after a failure. `onFailing` hears the reason
 * only once several reads in a row went wrong, and `null` when it is over. At
 * most one read is open at a time: a late or unwanted one is cancelled.
 *
 * Share `order` with everything else that fills the same list. An answer or a
 * failure older than what is shown is then dropped, and the list is read again.
 */
export function keepLoading<T>(options: {
  load: (signal: AbortSignal) => Promise<T>;
  onLoaded: (value: T) => void;
  onFailing: (reason: string | null) => void;
  everyMs?: number;
  order?: ReturnType<typeof createAnswerOrder>;
  wait?: Wait;
}): () => void {
  const wait = options.wait ?? timeouts;
  let alive = true;
  let failed = 0;
  let cancel = () => {};
  let request = new AbortController();
  const read = async () => {
    const current = new AbortController();
    request = current;
    const isNewest = options.order?.begin() ?? (() => true);
    try {
      const value = await withDeadline(options.load(current.signal), READ_TIMEOUT_MS);
      if (!alive) return;
      failed = 0;
      if (!isNewest()) {
        cancel = wait(() => void read(), retryDelaySeconds(0) * 1000);
        return;
      }
      options.onLoaded(value);
      options.onFailing(null);
      if (options.everyMs !== undefined) cancel = wait(() => void read(), options.everyMs);
    } catch (error) {
      current.abort();
      if (!alive) return;
      failed += 1;
      if (failed >= RETRIES_BEFORE_HELP && isNewest()) options.onFailing(failureReason(error));
      cancel = wait(() => void read(), retryDelaySeconds(failed - 1) * 1000);
    }
  };
  void read();
  return () => {
    alive = false;
    cancel();
    request.abort();
  };
}

/** Loads a panel and keeps it loaded without asking the person to retry. A new `refreshKey` reads at once. */
export function usePanelLoad<T>(
  load: (signal: AbortSignal) => Promise<T>,
  onLoaded: (value: T) => void,
  options: { everyMs?: number; refreshKey?: number } = {},
): { failing: string | null; reload: () => void } {
  const { everyMs, refreshKey } = options;
  const [failing, setFailing] = useState<string | null>(null);
  const [generation, setGeneration] = useState(0);
  const onLoadedRef = useRef(onLoaded);
  onLoadedRef.current = onLoaded;
  useEffect(
    () => keepLoading({ load, onLoaded: (value) => onLoadedRef.current(value), onFailing: setFailing, everyMs }),
    [load, everyMs, refreshKey, generation],
  );
  const reload = useCallback(() => setGeneration((value) => value + 1), []);
  return { failing, reload };
}
