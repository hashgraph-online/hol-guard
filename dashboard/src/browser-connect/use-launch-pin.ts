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
    item.action_envelope_json?.package_targets?.length === 1 &&
    !isWatchOnlyObservation(item) &&
    !retryCannotReuseApproval(item) &&
    requestSupportsScope(item, "allow", "artifact")
  );
}

/** The floating entry whose start this review holds: same AI tool, same package word. */
export function launchFloat(item: GuardApprovalRequest, floats: BrowserDriverFloat[]): BrowserDriverFloat | null {
  if (!launchCanBePinned(item)) return null;
  const started = item.action_envelope_json?.package_targets?.[0];
  return floats.find((float) => float.harness === item.harness && float.from === started) ?? null;
}

/** Pins the entry shown on the card. Refuses when the entry changed since the card read it. */
export async function pinLaunch(float: BrowserDriverFloat): Promise<void> {
  const preview = await previewBrowserConnect({ driver: float.driver, harness: float.harness, version: float.version });
  const change = preview.pinnedEntry;
  if (change === null || change.name !== float.entry || change.from !== float.from) {
    throw new BrowserConnectError(
      "settings_changed",
      409,
      `The ${float.entry} entry changed, so Guard did not pin it or allow this start. Reload this page to see it again.`,
    );
  }
  await confirmBrowserConnect(preview, float.version);
}

export function launchPinCopy(float: BrowserDriverFloat): { title: string; body: string } {
  return {
    title: "Pin and allow",
    body: `This entry runs whatever version is newest. Guard changes ${float.from} to version ${float.version} in your ${float.entry} entry, then allows this start once.`,
  };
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
  const pinnedFor = useRef<string | null>(null);
  const requestId = item?.request_id ?? null;
  const eligible = item !== null && launchCanBePinned(item);

  useEffect(() => {
    if (!eligible || item === null) return;
    let live = true;
    fetchBrowserDriverFloats()
      .then((floats) => {
        const float = launchFloat(item, floats);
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
      if (pinning && decision.action === "allow" && pinnedFor.current !== requestId) {
        await pinLaunch(float);
        pinnedFor.current = requestId;
      }
      await onResolve(decision);
    },
    [float, onResolve, pinning, requestId],
  );
  if (float === null) return { choice: null, allowLabel: null, onResolve };
  let allowLabel: string | null = null;
  if (pinning) allowLabel = "Pin and allow";
  else if (allowScope === "artifact") allowLabel = rememberExactAction ? LAUNCH_ALWAYS_LABEL : "Allow once";
  return { choice: { ...launchPinCopy(float), checked: pinning, onChange }, allowLabel, onResolve: resolve };
}
