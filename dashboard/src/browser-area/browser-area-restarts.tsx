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

/** Reads the connections once. A failed read shows nothing; it never blocks the page. */
export function DriverRestarts() {
  const [restarts, setRestarts] = useState<BrowserDriverRestart[]>([]);
  useEffect(() => {
    let live = true;
    fetchBrowserDriverRestarts()
      .then((rows) => { if (live) setRestarts(rows); })
      .catch(() => undefined);
    return () => { live = false; };
  }, []);
  return <DriverRestartCards restarts={restarts} />;
}
