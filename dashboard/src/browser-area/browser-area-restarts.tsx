import { useEffect, useState } from "react";
import { HiMiniArrowPath } from "react-icons/hi2";

import { fetchBrowserDriverRestarts, type BrowserDriverRestart } from "../browser-connect/browser-connect-api";

/**
 * One card per AI tool that still runs the browser server it had before
 * connect. Its browser calls keep their review until the tool restarts.
 */
export function DriverRestartCards(props: { restarts: BrowserDriverRestart[] }) {
  if (props.restarts.length === 0) return null;
  return (
    <div className="mt-4 space-y-3">
      {props.restarts.map((restart) => (
        <div
          key={`${restart.driver}:${restart.harness}`}
          role="status"
          className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm leading-6 text-amber-900"
        >
          <p className="flex items-start gap-2 font-semibold">
            <HiMiniArrowPath aria-hidden className="mt-1 size-4 shrink-0" />
            <span>{restart.message}</span>
          </p>
          <p className="mt-1 break-words">{restart.detail}</p>
          <p className="mt-1">Until then, Guard keeps asking about its browser calls.</p>
        </div>
      ))}
    </div>
  );
}

/** How often an open page asks again, so a restart clears its own notice. */
const RESTART_REFRESH_MS = 15_000;

/** The parts of the page the watcher uses, so a test can stand in for them. */
export type RestartPage = {
  onFocus: (listener: () => void) => () => void;
  every: (listener: () => void, ms: number) => () => void;
  hidden: () => boolean;
};

const windowPage: RestartPage = {
  onFocus: (listener) => {
    window.addEventListener("focus", listener);
    return () => window.removeEventListener("focus", listener);
  },
  every: (listener, ms) => {
    const timer = window.setInterval(listener, ms);
    return () => window.clearInterval(timer);
  },
  hidden: () => document.hidden,
};

/**
 * Reads the restarts now, when the person comes back to the page, and while it
 * stays in view. A failed read keeps what is shown, and an answer that arrives
 * after a newer one is dropped. Returns the function that stops it.
 */
export function watchDriverRestarts(
  load: () => Promise<BrowserDriverRestart[]>,
  show: (rows: BrowserDriverRestart[]) => void,
  page: RestartPage = windowPage,
): () => void {
  let asked = 0;
  let shown = 0;
  let live = true;
  const read = () => {
    asked += 1;
    const turn = asked;
    load()
      .then((rows) => {
        if (!live || turn < shown) return;
        shown = turn;
        show(rows);
      })
      .catch(() => undefined);
  };
  read();
  const stopFocus = page.onFocus(read);
  const stopTimer = page.every(() => { if (!page.hidden()) read(); }, RESTART_REFRESH_MS);
  return () => {
    live = false;
    stopFocus();
    stopTimer();
  };
}

/** The restart notices of this device. They never block the page. */
export function DriverRestarts() {
  const [restarts, setRestarts] = useState<BrowserDriverRestart[]>([]);
  useEffect(() => watchDriverRestarts(fetchBrowserDriverRestarts, setRestarts), []);
  return <DriverRestartCards restarts={restarts} />;
}
