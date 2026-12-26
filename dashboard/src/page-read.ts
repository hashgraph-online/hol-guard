import { useEffect, useMemo, useRef } from "react";

/** A read that has not answered by now may be hung, so the next retry starts another one. */
export const PAGE_READ_LIMIT_MS = 20_000;

export type PageAnswer<T> = { value: T } | { error: unknown };

/**
 * One page's read. Retries share a read that is still under way: replacing it
 * would throw away an answer that is only slow, and a page whose reads take
 * longer than the retry delay would then never recover.
 */
export function createPageRead<T>(
  read: () => Promise<T>,
  onAnswer: (answer: PageAnswer<T>) => void,
  now: () => number = Date.now,
) {
  let started = 0;
  let oldestWanted = 0;
  let underWay: { startedAt: number; done: Promise<void> } | null = null;

  const start = (): Promise<void> => {
    started += 1;
    const turn = started;
    const settle = (answer: PageAnswer<T>) => {
      if (underWay === entry) underWay = null;
      if (turn < oldestWanted) return;
      // An older read that failed says nothing about the newer one still under way.
      if ("error" in answer && turn < started) return;
      oldestWanted = turn;
      onAnswer(answer);
    };
    const entry = {
      startedAt: now(),
      done: read().then((value) => settle({ value }), (error: unknown) => settle({ error })),
    };
    underWay = entry;
    return entry.done;
  };

  return {
    /** Reads what is true now, after a change: answers to earlier reads no longer count. */
    fresh(): Promise<void> {
      oldestWanted = started + 1;
      return start();
    },
    /** Reads again after a failure. Settles once that read has been answered. */
    again(): Promise<void> {
      return underWay !== null && now() - underWay.startedAt < PAGE_READ_LIMIT_MS ? underWay.done : start();
    },
    /** The page moved on; nothing that still arrives belongs to it. */
    close(): void {
      oldestWanted = Number.POSITIVE_INFINITY;
    },
  };
}

/** Reads when the page opens and whenever `read` changes. `onStart` runs before each of those reads. */
export function usePageRead<T>(
  read: () => Promise<T>,
  onStart: () => void,
  onAnswer: (answer: PageAnswer<T>) => void,
): { fresh: () => Promise<void>; again: () => Promise<void> } {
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
  return useMemo(() => ({
    fresh: () => current.current?.fresh() ?? Promise.resolve(),
    again: () => current.current?.again() ?? Promise.resolve(),
  }), []);
}
