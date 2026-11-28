import { useEffect, useMemo, useState } from "react";

import type {
  GuardApprovalRequest,
  GuardTemporaryMcpGrantDuration,
  GuardTemporaryMcpGrantTarget,
} from "./guard-types";
import {
  buildTemporaryMcpResolutionFields,
  defaultTemporaryMcpDuration,
  defaultTemporaryMcpTarget,
  temporaryMcpAllowButtonLabel,
  temporaryMcpApprovalOptions,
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
  const [duration, setDuration] = useState<GuardTemporaryMcpGrantDuration>(() =>
    options ? defaultTemporaryMcpDuration(options) : "once",
  );

  useEffect(() => {
    setTarget(options ? defaultTemporaryMcpTarget(options) : "exact");
    setDuration(options ? defaultTemporaryMcpDuration(options) : "once");
  }, [subjectKey]);

  // A refreshed card may stop offering the current pick; fall back to its defaults.
  const selection = validTemporaryMcpSelection(options, target, duration);
  const fields = buildTemporaryMcpResolutionFields(options, selection.target, selection.duration, suppressed);
  const granting = Object.keys(fields).length > 0;
  return {
    options,
    target: selection.target,
    duration: selection.duration,
    setTarget,
    setDuration,
    fields,
    allowLabel: granting ? temporaryMcpAllowButtonLabel(selection.duration) : null,
  };
}
