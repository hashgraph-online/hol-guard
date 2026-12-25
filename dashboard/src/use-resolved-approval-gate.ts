import { useCallback, useEffect, useRef, useState } from "react";
import { fetchSettings } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { createAnswerOrder } from "./use-automatic-retry";

type ApprovalGateFetcher = () => Promise<{
  settings: { approval_gate?: GuardApprovalGatePublicConfig | null };
}>;

export async function fetchResolvedApprovalGate(
  fetcher: ApprovalGateFetcher = fetchSettings,
): Promise<GuardApprovalGatePublicConfig | null> {
  const payload = await fetcher();
  return payload.settings.approval_gate ?? null;
}

export function useResolvedApprovalGate(initialGate: GuardApprovalGatePublicConfig | null) {
  const [resolvedApprovalGate, setResolvedApprovalGate] =
    useState<GuardApprovalGatePublicConfig | null>(initialGate);

  useEffect(() => {
    setResolvedApprovalGate(initialGate);
  }, [initialGate]);

  const answerOrderRef = useRef(createAnswerOrder());
  const refreshApprovalGate = useCallback(async (options?: { failClosed?: boolean }) => {
    const mayShow = answerOrderRef.current.begin();
    try {
      const gate = await fetchResolvedApprovalGate();
      // An older answer could close an approval form that a newer one opened.
      if (mayShow()) setResolvedApprovalGate(gate);
      return gate;
    } catch (error) {
      if (options?.failClosed) {
        throw error;
      }
      return resolvedApprovalGate;
    }
  }, [resolvedApprovalGate]);

  const resolveApprovalGate = useCallback(async (options?: { failClosed?: boolean }) => {
    if (resolvedApprovalGate !== null) {
      return resolvedApprovalGate;
    }
    return refreshApprovalGate(options);
  }, [refreshApprovalGate, resolvedApprovalGate]);

  return { resolvedApprovalGate, resolveApprovalGate, refreshApprovalGate };
}
