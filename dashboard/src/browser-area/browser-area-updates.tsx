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

const OFFERED_STATES: readonly BrowserDriverUpdate["state"][] = ["available", "publisher_changed", "publisher_unknown"];

/** The rows worth a card: a newer version past the cool-down that Guard has not pinned. */
export function offeredUpdates(updates: BrowserDriverUpdate[]): BrowserDriverUpdate[] {
  return updates.filter(
    (update) =>
      OFFERED_STATES.includes(update.state) &&
      update.version !== null &&
      update.pinnedVersion !== null &&
      update.harnesses.length + update.manualHarnesses.length > 0,
  );
}

function harnessLabel(id: string): string {
  return CONNECT_HARNESSES.find((harness) => harness.id === id)?.label ?? id;
}

function publisherLabel(state: BrowserDriverUpdate["state"]): string {
  if (state === "available") return "same publisher";
  if (state === "publisher_changed") return "from a different publisher";
  return "publisher unknown";
}

/** Why the card offers a button, or why it does not. */
function updateNote(update: BrowserDriverUpdate): string {
  if (update.state === "available") {
    return "Guard keeps the current version until you choose. Updating re-pins and records the new version.";
  }
  const reason =
    update.state === "publisher_changed"
      ? "The account that published this version is not the one that published the version you run."
      : "The registry does not name the publisher of both versions, so Guard cannot compare them.";
  return `${reason} Guard offers no update button for it. Check the release, then pin it by hand with hol-guard browser connect ${update.driver} --harness <AI tool> --pin ${update.version}.`;
}

/** The AI tools whose own entry Guard never rewrites, and how to move them by hand. */
function ManualUpdate(props: { update: BrowserDriverUpdate }) {
  const { update } = props;
  if (update.manualHarnesses.length === 0) return null;
  const labels = update.manualHarnesses.map(harnessLabel).join(", ");
  return (
    <p className="mt-2">
      {labels}: Guard does not change this entry because you wrote or edited it. Set its package version to {update.version}, then run hol-guard browser connect {update.driver} --harness {update.manualHarnesses.length === 1 ? update.manualHarnesses[0] : "<AI tool>"} --pin {update.version} to record it.
    </p>
  );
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
                {publisherLabel(update.state)}
              </span>
            </p>
            <p className="mt-1">
              {updateNote(update)}
            </p>
            <ManualUpdate update={update} />
            {samePublisher && update.harnesses.length > 0 ? (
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
