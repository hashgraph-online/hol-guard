import { useCallback, useEffect, useRef, useState } from "react";

import { retryCannotReuseApproval } from "../approval-retry-guidance";
import { requestSupportsScope } from "../approval-scopes";
import { isWatchOnlyObservation } from "../approval-center-utils";
import type { DecisionScope, GuardApprovalRequest } from "../guard-types";
import { LAUNCH_ALWAYS_LABEL, type LaunchPinChoice } from "../mcp-call/mcp-decision-choice";
import type { ReviewWorkspaceProps } from "../review-workspace";
import {
  BrowserConnectError,
  confirmBrowserConnect,
  fetchBrowserDriverFloats,
  previewBrowserConnect,
  type BrowserDriverFloat,
} from "./browser-connect-api";

/** Whether this review holds one package start that an approval can let through once. */
export function launchCanBePinned(item: GuardApprovalRequest): boolean {
  return (
    item.artifact_type === "package_request" &&
    item.package_start?.targets.length === 1 &&
    !isWatchOnlyObservation(item) &&
    !retryCannotReuseApproval(item) &&
    requestSupportsScope(item, "allow", "artifact")
  );
}

async function sha256(text: string): Promise<string | null> {
  if (globalThis.crypto?.subtle === undefined) return null;
  const digest = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * The floating entry whose start this review holds: same AI tool, same package
 * word and the same whole start command. A start that two entries share names
 * neither, so it gets no pin.
 */
export async function launchFloat(
  item: GuardApprovalRequest,
  floats: BrowserDriverFloat[],
): Promise<BrowserDriverFloat | null> {
  const start = item.package_start;
  if (!start || !launchCanBePinned(item)) return null;
  const launch = await sha256(start.command);
  if (launch === null) return null;
  const found = floats.filter((float) => (
    float.harness === item.harness && float.from === start.targets[0] && float.launchSha256 === launch
  ));
  return found.length === 1 ? found[0]! : null;
}

/**
 * Pins the entry shown on the card. Refuses when any part of the entry changed
 * since the card read it. `tried` is whether this card already sent the
 * confirmation: its answer may have been lost after Guard made the change.
 */
export async function pinLaunch(float: BrowserDriverFloat, attempt = { tried: false }): Promise<{ recorded: boolean }> {
  const preview = await previewBrowserConnect({ driver: float.driver, harness: float.harness, version: float.version });
  const change = preview.pinnedEntry;
  if (
    attempt.tried &&
    change === null &&
    preview.action === "already_connected" &&
    // With a second entry, the version this answer is about may be the other one's.
    preview.connectedAs.length === 1 &&
    preview.connectedAs[0] === float.entry &&
    !preview.floatingEntries.includes(float.entry) &&
    // Set only when the entry starts another version than the one offered here.
    preview.unrecordedVersion === null
  ) return { recorded: !preview.recordsOnly };
  if (
    change === null ||
    change.name !== float.entry ||
    change.from !== float.from ||
    change.entrySha256 !== float.entrySha256
  ) {
    throw new BrowserConnectError(
      "settings_changed",
      409,
      attempt.tried
        ? `Guard could not confirm that the ${float.entry} entry is pinned, so it did not allow this start. Reload this page to see it again.`
        : `The ${float.entry} entry changed, so Guard did not pin it or allow this start. Reload this page to see it again.`,
    );
  }
  attempt.tried = true;
  const { driverRecorded } = await confirmBrowserConnect(preview, float.version);
  return { recorded: driverRecorded };
}

/** The entry is pinned, but later starts still ask. Said before this start is allowed, while the card is open. */
export function notRecorded(float: BrowserDriverFloat): BrowserConnectError {
  return new BrowserConnectError(
    "driver_not_recorded",
    503,
    `Guard pinned your ${float.entry} entry to version ${float.version} but could not record that version yet, so it asks again at the next start. Choose Pin and allow again to let this start run once.`,
  );
}

/** What the pin choice says, before and after Guard changed the entry. */
export function launchPinCopy(float: BrowserDriverFloat, pinned = false): { title: string; body: string } {
  const body = pinned
    ? `Your ${float.entry} entry is already pinned to version ${float.version}. This start still needs your answer. Choose Pin and allow again to let it run once.`
    : `This entry runs whatever version is newest. Guard changes ${float.from} to version ${float.version} in your ${float.entry} entry for later starts. This start still runs the newest version once.`;
  return { title: "Pin and allow", body };
}

type OnResolve = ReviewWorkspaceProps["onResolve"];

/**
 * The pin choice on a review that holds the start of a floating browser driver
 * entry. Nothing is written until the person picks it and the allow is being
 * saved, so a cancelled password prompt leaves the settings as they were.
 */
export function useLaunchPin(
  item: GuardApprovalRequest | null,
  selection: { allowScope: DecisionScope; rememberExactAction: boolean; onResolve: OnResolve },
): { choice: LaunchPinChoice | null; allowLabel: string | null; onResolve: OnResolve } {
  const { allowScope, rememberExactAction, onResolve } = selection;
  const [found, setFound] = useState<{ requestId: string; float: BrowserDriverFloat } | null>(null);
  const [chosenFor, setChosenFor] = useState<string | null>(null);
  const [pinnedFor, setPinnedFor] = useState<string | null>(null);
  const attempt = useRef<{ requestId: string | null; tried: boolean; pinned: boolean }>({ requestId: null, tried: false, pinned: false });
  const requestId = item?.request_id ?? null;
  const eligible = item !== null && launchCanBePinned(item);

  useEffect(() => {
    if (!eligible || item === null) return;
    let live = true;
    fetchBrowserDriverFloats()
      .then((floats) => launchFloat(item, floats))
      .then((float) => {
        if (live) setFound(float === null ? null : { requestId: item.request_id, float });
      })
      .catch(() => undefined);
    return () => { live = false; };
  }, [requestId, eligible]);

  const float = eligible && found?.requestId === requestId ? found.float : null;
  const once = allowScope === "artifact" && !rememberExactAction;
  const pinning = float !== null && once && chosenFor === requestId;
  const onChange = useCallback((checked: boolean) => setChosenFor(checked ? requestId : null), [requestId]);
  const resolve = useCallback<OnResolve>(
    async (decision) => {
      // A retry after the allow failed must not pin the same entry twice.
      if (pinning && decision.action === "allow") {
        if (attempt.current.requestId !== requestId) attempt.current = { requestId, tried: false, pinned: false };
        const current = attempt.current;
        if (!current.pinned) {
          const { recorded } = await pinLaunch(float, current);
          current.pinned = true;
          setPinnedFor(requestId);
          if (!recorded) throw notRecorded(float);
        }
      }
      await onResolve(decision);
    },
    [float, onResolve, pinning, requestId],
  );
  if (float === null) return { choice: null, allowLabel: null, onResolve };
  let allowLabel: string | null = null;
  if (pinning) allowLabel = "Pin and allow";
  else if (allowScope === "artifact") allowLabel = rememberExactAction ? LAUNCH_ALWAYS_LABEL : "Allow once";
  return { choice: { ...launchPinCopy(float, pinnedFor === requestId), checked: pinning, onChange }, allowLabel, onResolve: resolve };
}
