import { useCallback, useEffect, useRef, useState } from "react";
import { RETRIES_BEFORE_HELP, retryDelaySeconds, withDeadline } from "./use-automatic-retry";

/** A read that has not answered by now counts as failed, so a hung request never stops the loop. */
const READ_TIMEOUT_MS = 30_000;

type Wait = (task: () => void, ms: number) => () => void;
const timeouts: Wait = (task, ms) => {
  const id = setTimeout(task, ms);
  return () => clearTimeout(id);
};

/**
 * Reads until the returned stop is called: again every `everyMs` when that is
 * set, and on a growing delay after a failure. `onFailing` hears about a
 * failure only once several reads in a row went wrong, and again when it is over.
 */
export function keepLoading<T>(options: {
  load: () => Promise<T>;
  onLoaded: (value: T) => void;
  onFailing: (failing: boolean) => void;
  everyMs?: number;
  wait?: Wait;
}): () => void {
  const wait = options.wait ?? timeouts;
  let alive = true;
  let failed = 0;
  let cancel = () => {};
  const read = async () => {
    try {
      const value = await withDeadline(options.load(), READ_TIMEOUT_MS);
      if (!alive) return;
      failed = 0;
      options.onLoaded(value);
      options.onFailing(false);
      if (options.everyMs !== undefined) cancel = wait(() => void read(), options.everyMs);
    } catch {
      if (!alive) return;
      failed += 1;
      if (failed >= RETRIES_BEFORE_HELP) options.onFailing(true);
      cancel = wait(() => void read(), retryDelaySeconds(failed - 1) * 1000);
    }
  };
  void read();
  return () => {
    alive = false;
    cancel();
  };
}

/** Loads a panel and keeps it loaded without asking the person to retry. A new `refreshKey` reads at once. */
export function usePanelLoad<T>(
  load: () => Promise<T>,
  onLoaded: (value: T) => void,
  options: { everyMs?: number; refreshKey?: number } = {},
): { failing: boolean; reload: () => void } {
  const { everyMs, refreshKey } = options;
  const [failing, setFailing] = useState(false);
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
