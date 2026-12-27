import { useEffect, useMemo, useRef } from "react";

import { useGuardReturnCount } from "./guard-away-context";
import { retryDelaySeconds, withDeadline } from "./use-automatic-retry";

/** A read that has not answered by now may be hung, so the next retry starts another one. */
export const PAGE_READ_LIMIT_MS = 20_000;

export type PageAnswer<T> = { value: T } | { error: unknown };

/**
 * One page's read. Retries share a read that is still under way: replacing it
 * would throw away an answer that is only slow, and a page whose reads take
 * longer than the retry delay would then never recover. A read that is replaced
 * is cancelled, so hung ones never pile up and use every connection to Guard.
 */
export function createPageRead<T>(
  read: (signal: AbortSignal) => Promise<T>,
  onAnswer: (answer: PageAnswer<T>) => void,
  now: () => number = Date.now,
) {
  let started = 0;
  let oldestWanted = 0;
  let underWay: { startedAt: number; done: Promise<boolean>; request: AbortController } | null = null;

  const start = (): Promise<boolean> => {
    started += 1;
    const turn = started;
    underWay?.request.abort();
    const request = new AbortController();
    const settle = (answer: PageAnswer<T>): boolean => {
      if (underWay === entry) underWay = null;
      if (turn < oldestWanted) return false;
      // An older read that failed says nothing about the newer one still under way.
      if ("error" in answer && turn < started) return false;
      oldestWanted = turn;
      onAnswer(answer);
      return "value" in answer;
    };
    const entry = {
      startedAt: now(),
      request,
      done: read(request.signal).then((value) => settle({ value }), (error: unknown) => settle({ error })),
    };
    underWay = entry;
    return entry.done;
  };

  return {
    /** Reads what is true now, after a change: answers to earlier reads no longer count. Tells whether it was read. */
    fresh(): Promise<boolean> {
      oldestWanted = started + 1;
      return start();
    },
    /** Reads again after a failure. Settles once that read has been answered. */
    again(): Promise<boolean> {
      return underWay !== null && now() - underWay.startedAt < PAGE_READ_LIMIT_MS ? underWay.done : start();
    },
    /** The page moved on; nothing that still arrives belongs to it. */
    close(): void {
      oldestWanted = Number.POSITIVE_INFINITY;
      underWay?.request.abort();
    },
  };
}

/** Runs `read` until it says it was answered. The returned stop ends that. */
export function readUntilAnswered(
  read: () => Promise<boolean>,
  wait: (task: () => void, ms: number) => ReturnType<typeof setTimeout> = setTimeout,
): () => void {
  let stopped = false;
  let failed = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const run = async () => {
    const answered = await withDeadline(read(), PAGE_READ_LIMIT_MS).catch(() => false);
    if (stopped || answered) return;
    timer = wait(() => void run(), retryDelaySeconds(failed) * 1000);
    failed += 1;
  };
  void run();
  return () => {
    stopped = true;
    clearTimeout(timer);
  };
}

/**
 * Reads when the page opens, whenever `read` changes, and after Guard was away.
 * `onStart` runs before each read except the last kind, which keeps the page as it is.
 */
export function usePageRead<T>(
  read: (signal: AbortSignal) => Promise<T>,
  onStart: () => void,
  onAnswer: (answer: PageAnswer<T>) => void,
): { fresh: () => Promise<boolean>; again: () => Promise<boolean> } {
  const handlers = useRef({ onStart, onAnswer });
  handlers.current = { onStart, onAnswer };
  const current = useRef<ReturnType<typeof createPageRead<T>> | null>(null);
  useEffect(() => {
    const pageRead = createPageRead(read, (answer) => handlers.current.onAnswer(answer));
    current.current = pageRead;
    handlers.current.onStart();
    void pageRead.fresh();
    return () => pageRead.close();
  }, [read]);
  const guardReturns = useGuardReturnCount();
  const seenReturns = useRef(guardReturns);
  useEffect(() => {
    if (seenReturns.current === guardReturns) return undefined;
    seenReturns.current = guardReturns;
    return readUntilAnswered(() => current.current?.fresh() ?? Promise.resolve(true));
  }, [guardReturns]);
  return useMemo(() => ({
    fresh: () => current.current?.fresh() ?? Promise.resolve(false),
    again: () => current.current?.again() ?? Promise.resolve(false),
  }), []);
}
