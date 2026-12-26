import { useEffect, useMemo, useState } from "react";

import {
  browserSiteDenyBlockLabel,
  browserSiteDenyOptions,
  buildBrowserSiteDenyFields,
  defaultBrowserSiteDenyDuration,
  type BrowserSiteDenyPick,
} from "./browser-site-deny";
import type {
  GuardApprovalRequest,
  GuardBrowserSiteDenyDuration,
  GuardTemporaryMcpGrantDuration,
  GuardTemporaryMcpGrantTarget,
} from "./guard-types";
import {
  buildTemporaryMcpResolutionFields,
  defaultTemporaryMcpTarget,
  durableSiteGrantFields,
  temporaryMcpAllowButtonLabel,
  temporaryMcpApprovalOptions,
  temporaryMcpDurationForPick,
  validTemporaryMcpSelection,
} from "./temporary-mcp-approval";

/**
 * The bounded grant a review card offers beside Allow once and Always allow,
 * driven by the native `temporary_mcp_approval` options. Picking "Once", or
 * `suppressed` (the exact action is remembered, or the row is a Watch-only
 * finding), submits no grant fields, so the existing paths are unchanged.
 */
export function useTemporaryMcpGrant(
  item: GuardApprovalRequest | null,
  subjectKey: string | null,
  suppressed: boolean,
) {
  const options = useMemo(() => (item ? temporaryMcpApprovalOptions(item) : null), [item]);
  const [target, setTarget] = useState<GuardTemporaryMcpGrantTarget>(() =>
    options ? defaultTemporaryMcpTarget(options) : "exact",
  );
  const [duration, setDuration] = useState<GuardTemporaryMcpGrantDuration>("once");

  useEffect(() => {
    setTarget(options ? defaultTemporaryMcpTarget(options) : "exact");
    setDuration("once");
  }, [subjectKey]);

  // The card starts on Allow once, also when no target it offers takes "once". Only a target the
  // reviewer picks brings a longer duration with it, so the Allow button never widens on its own.
  const pickTarget = (picked: GuardTemporaryMcpGrantTarget) => {
    setTarget(picked);
    setDuration(temporaryMcpDurationForPick(options, picked, duration));
  };

  // A refreshed card may stop offering the current pick; fall back to its defaults.
  const selection = validTemporaryMcpSelection(options, target, duration);
  // A duration is picked for the target on screen, which may have replaced the one picked before.
  const pickDuration = (picked: GuardTemporaryMcpGrantDuration) => {
    setTarget(selection.target);
    setDuration(picked);
  };
  const fields = buildTemporaryMcpResolutionFields(options, selection.target, selection.duration, suppressed);
  const granting = Object.keys(fields).length > 0;
  return {
    options,
    target: selection.target,
    duration: selection.duration,
    setTarget: pickTarget,
    setDuration: pickDuration,
    fields,
    /** What the Always choice files: the durable site grant, or null for the exact call only. */
    alwaysFields: durableSiteGrantFields(options),
    allowLabel: granting ? temporaryMcpAllowButtonLabel(selection.duration) : null,
  };
}

/**
 * The "Block on this site" pick a review card offers beside the plain block, driven by the native
 * `browser_site_deny` choices. It starts on "Only this call", so the Block button and its shortcut
 * never file a site block the reviewer did not pick, and it rides only on the exact-call block.
 */
export function useBrowserSiteDeny(item: GuardApprovalRequest | null, subjectKey: string | null, exactCallBlock: boolean) {
  const options = useMemo(() => browserSiteDenyOptions(item), [item]);
  const [target, setTarget] = useState<BrowserSiteDenyPick>("none");
  const [duration, setDuration] = useState<GuardBrowserSiteDenyDuration>(() =>
    options ? defaultBrowserSiteDenyDuration(options) : "always",
  );

  useEffect(() => {
    setTarget("none");
    setDuration(options ? defaultBrowserSiteDenyDuration(options) : "always");
  }, [subjectKey]);

  const offered = options !== null && exactCallBlock;
  const picked = offered && target !== "none" && options.allowed_targets.includes(target) ? target : "none";
  // A refreshed card may stop offering the current duration; fall back to its default.
  const lasting = options === null || options.allowed_durations.includes(duration)
    ? duration
    : defaultBrowserSiteDenyDuration(options);
  const fields = buildBrowserSiteDenyFields(options, picked, lasting, exactCallBlock);
  return {
    options: offered ? options : null,
    target: picked,
    duration: lasting,
    setTarget,
    setDuration,
    fields,
    blockLabel: Object.keys(fields).length > 0 ? browserSiteDenyBlockLabel(picked) : null,
  };
}
