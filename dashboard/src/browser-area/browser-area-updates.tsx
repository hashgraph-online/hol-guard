import { useEffect, useState } from "react";
import { HiMiniArrowUpCircle } from "react-icons/hi2";

import {
  browserConnectPath,
  CONNECT_HARNESSES,
  fetchBrowserDriverUpdates,
  type BrowserDriverUpdate,
} from "../browser-connect/browser-connect-api";
import { commitDashboardLocation } from "../dashboard-location";
import { guardAwareHref } from "../guard-api";
import { ACTION } from "./browser-area-rows";

/** The rows worth a card: a newer version past the cool-down that Guard has not pinned. */
export function offeredUpdates(updates: BrowserDriverUpdate[]): BrowserDriverUpdate[] {
  return updates.filter(
    (update) =>
      (update.state === "available" || update.state === "publisher_changed") &&
      update.version !== null &&
      update.pinnedVersion !== null &&
      update.harnesses.length > 0,
  );
}

function harnessLabel(id: string): string {
  return CONNECT_HARNESSES.find((harness) => harness.id === id)?.label ?? id;
}

/**
 * One card per driver with a newer version to offer. Guard never moves a pin
 * on its own: each button opens the connect page for that AI tool, where the
 * person sees the new entry and confirms it.
 */
export function DriverUpdateCards(props: { updates: BrowserDriverUpdate[] }) {
  const offered = offeredUpdates(props.updates);
  if (offered.length === 0) return null;
  return (
    <div className="mt-4 space-y-3">
      {offered.map((update) => {
        const samePublisher = update.state === "available";
        return (
          <div
            key={`${update.driver}:${update.pinnedVersion}`}
            role="status"
            className={`rounded-xl border px-4 py-3 text-sm leading-6 ${samePublisher ? "border-brand-blue/20 bg-brand-blue/5 text-brand-dark" : "border-amber-200 bg-amber-50 text-amber-900"}`}
          >
            <p className="flex items-start gap-2 font-semibold">
              <HiMiniArrowUpCircle aria-hidden className="mt-1 size-4 shrink-0" />
              <span>
                Update available: {update.label} {update.pinnedVersion} to {update.version},{" "}
                {samePublisher ? "same publisher" : "from a different publisher"}
              </span>
            </p>
            <p className="mt-1">
              {samePublisher
                ? "Guard keeps the current version until you choose. Updating re-pins and records the new version."
                : `The account that published this version is not the one that published the version you run. Guard offers no update button for it. Check the release, then pin it by hand with hol-guard browser connect ${update.driver} --harness <AI tool> --pin ${update.version}.`}
            </p>
            {samePublisher ? (
            <div className="mt-3 flex flex-wrap gap-2">
              {update.harnesses.map((harness) => {
                const path = browserConnectPath({ driver: update.driver, harness, version: update.version ?? undefined });
                return (
                  <a
                    key={harness}
                    className={ACTION}
                    href={typeof window === "undefined" ? path : guardAwareHref(path)}
                    onClick={(event) => {
                      if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) return;
                      event.preventDefault();
                      commitDashboardLocation(guardAwareHref(path));
                    }}
                  >
                    Update in {harnessLabel(harness)}
                  </a>
                );
              })}
            </div>
            ) : null}
          </div>
        );
      })}
    </div>
  );
}

/** Reads the update check once. A failed check shows nothing; it never blocks the page. */
export function DriverUpdates() {
  const [updates, setUpdates] = useState<BrowserDriverUpdate[]>([]);
  useEffect(() => {
    let live = true;
    fetchBrowserDriverUpdates()
      .then((rows) => { if (live) setUpdates(rows); })
      .catch(() => undefined);
    return () => { live = false; };
  }, []);
  return <DriverUpdateCards updates={updates} />;
}
