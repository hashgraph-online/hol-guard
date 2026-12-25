import { useEffect, useState } from "react";
import { HiMiniExclamationTriangle } from "react-icons/hi2";

import { fetchBrowserDriverFloats, type BrowserDriverFloat } from "../browser-connect/browser-connect-api";
import { PinDriverLink } from "../browser-connect/pin-driver-link";
import { ACTION } from "./browser-area-rows";

/**
 * One card per entry that starts whatever driver version is newest. The button
 * opens the connect page, where the person confirms the one change.
 */
export function DriverPinCards(props: { floats: BrowserDriverFloat[] }) {
  if (props.floats.length === 0) return null;
  return (
    <div className="mt-4 space-y-3">
      {props.floats.map((float) => (
        <div
          key={`${float.driver}:${float.harness}:${float.entry}`}
          role="status"
          className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm leading-6 text-amber-900"
        >
          <p className="flex items-start gap-2 font-semibold">
            <HiMiniExclamationTriangle aria-hidden className="mt-1 size-4 shrink-0" />
            <span className="min-w-0 break-words">
              {float.harnessLabel} starts {float.driverLabel} without an exact version
            </span>
          </p>
          <p className="mt-1 break-words">
            The {float.entry} entry can run a newer version than the one you checked. Pin it to {float.version}, so each start runs the version you confirmed.
          </p>
          <div className="mt-3">
            <PinDriverLink className={ACTION} driver={float.driver} harness={float.harness} version={float.version}>
              Pin this driver
            </PinDriverLink>
          </div>
        </div>
      ))}
    </div>
  );
}

/** Reads the entries once. A failed read shows nothing; it never blocks the page. */
export function DriverPins() {
  const [floats, setFloats] = useState<BrowserDriverFloat[]>([]);
  useEffect(() => {
    let live = true;
    fetchBrowserDriverFloats()
      .then((rows) => { if (live) setFloats(rows); })
      .catch(() => undefined);
    return () => { live = false; };
  }, []);
  return <DriverPinCards floats={floats} />;
}
