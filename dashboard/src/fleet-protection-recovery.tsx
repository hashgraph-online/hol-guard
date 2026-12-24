import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  HiMiniArrowPath,
  HiMiniCheckCircle,
  HiMiniChevronDown,
  HiMiniWrenchScrewdriver,
} from "react-icons/hi2";
import { ActionButton } from "./approval-center-primitives";
import { ApprovalProofModal } from "./approval-proof-modal";
import {
  AUTOMATIC_REPAIR_DELAY_MS,
  automaticRepairDue,
  recordAutomaticRepair,
  repairProofRejected,
  repairUntilSettled,
} from "./automatic-protection-repair";
import { CloudPolicyRecovery, type CloudPolicyRecoveryInput } from "./cloud-policy-recovery";
import type { GuardRepairCredentials } from "./guard-repair-api";
import type { GuardApprovalGatePublicConfig, GuardProtectionHealth } from "./guard-types";
import { defaultConnectHarness } from "./apps/app-catalog";
import {
  hasRepairableProtectionGap,
  isUnsupportedPlatformCheck,
  remainingProtectionRepairParts,
} from "./protection-health";
import {
  recoverySummary,
  repairButtonLabel,
} from "./fleet-protection-recovery-copy";
import {
  actionForCheck,
  ProtectionGapItem,
  StalledRepairPanel,
  HarnessSettingsLink,
} from "./fleet-protection-recovery-parts";
import {
  activeFailedHarnesses,
  nextProtectionRepairOutcome,
  protectionGapSignature,
  ProtectionRepairFlowError,
  RECHECK_UNAVAILABLE_SIGNATURE,
  repairOutcomeIsStalled,
  resetRepairOutcomeTracker,
} from "./protection-repair-flow";
import type { ProtectionRepairOutcomeTracker } from "./protection-repair-flow";
import { fetchResolvedApprovalGate } from "./use-resolved-approval-gate";

export { cloudPolicyRecoveryHint } from "./cloud-policy-recovery";
export { hasRepairableProtectionGap, isUnsupportedPlatformCheck } from "./protection-health";

type RepairState = {
  status: "working" | "success" | "error";
  message: string;
  failedHarnesses?: string[];
};

type ProofRequest = {
  gate: GuardApprovalGatePublicConfig;
  error: string | null;
};

type FleetProtectionRecoveryProps = {
  cloudPolicy: CloudPolicyRecoveryInput;
  health: GuardProtectionHealth;
  repairHarness?: string;
  repairHarnesses: string[];
  connectHarness?: string;
  onRepairProtection: (harnesses: string[]) => Promise<string>;
  onRepairHarness?: (harness: string) => void;
};

export function FleetProtectionRecovery(props: FleetProtectionRecoveryProps) {
  const [repairState, setRepairState] = useState<RepairState | null>(null);
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [repairOutcomeTracker, setRepairOutcomeTracker] = useState<ProtectionRepairOutcomeTracker | null>(null);
  const [proofRequest, setProofRequest] = useState<ProofRequest | null>(null);
  const gaps = props.health.checks.filter((check) => check.status !== "pass");
  const hasRepairableGaps = hasRepairableProtectionGap(gaps);
  const unsupportedGaps = gaps.filter(isUnsupportedPlatformCheck);
  const hasUnsupportedGaps = unsupportedGaps.length > 0;
  const unsupportedOnly = gaps.length > 0 && !hasRepairableGaps;
  const repairableGaps = gaps.filter((check) => !isUnsupportedPlatformCheck(check));
  const failCount = repairableGaps.filter((check) => check.status === "fail").length;
  const unknownCount = repairableGaps.length - failCount;
  const needsConnectedApp = remainingProtectionRepairParts(props.health).needsConnectedApp;
  const currentGapSignature = protectionGapSignature(props.health.checks);
  const repairStalled = repairOutcomeIsStalled(repairOutcomeTracker, currentGapSignature);
  // A failed check repairs on its own. An unproven one often settles by itself.
  const repairsAutomatically = failCount > 0 && !needsConnectedApp && !repairStalled;
  const [automaticSignature, setAutomaticSignature] = useState<string | null>(() =>
    typeof window !== "undefined" && repairsAutomatically && automaticRepairDue(currentGapSignature)
      ? currentGapSignature
      : null,
  );
  const runningRef = useRef(false);
  const repairHarnessKey = props.repairHarnesses.join("\u0000");
  const repairHarnessList = useMemo(
    () => repairHarnessKey ? repairHarnessKey.split("\u0000") : [],
    [repairHarnessKey],
  );
  const handleRepair = useCallback(async (options: {
    credentials?: GuardRepairCredentials;
    gate?: GuardApprovalGatePublicConfig | null;
    mayRunFullRepair: boolean;
  }) => {
    if (!hasRepairableGaps || runningRef.current) return;
    runningRef.current = true;
    setRepairState({
      status: "working",
      message: hasUnsupportedGaps
        ? "Repairing supported local protection. Containment remains unavailable on this platform…"
        : "Repairing app hooks, local runtime, local rule packs, and local integrity…",
    });
    try {
      const message = await repairUntilSettled({
        repairProtection: () => props.onRepairProtection(props.repairHarnesses),
        credentials: options.credentials,
        mayRunFullRepair: options.mayRunFullRepair,
      });
      setRepairState({ status: "success", message });
      setRepairOutcomeTracker(null);
    } catch (error: unknown) {
      if (options.gate && options.credentials !== undefined && repairProofRejected(error)) {
        setRepairState(null);
        setProofRequest({ gate: options.gate, error: error.message });
        return;
      }
      const message =
        error instanceof Error
          ? error.message
          : "Repair paused before every protection step completed. Retry to continue safely.";
      const outcomeSignature =
        error instanceof ProtectionRepairFlowError && error.signature
          ? error.signature
          : protectionGapSignature(props.health.checks);
      const outcomeHealthSignature =
        outcomeSignature === RECHECK_UNAVAILABLE_SIGNATURE
          ? protectionGapSignature(props.health.checks)
          : outcomeSignature;
      setRepairOutcomeTracker((tracker) =>
        nextProtectionRepairOutcome(tracker, outcomeSignature, outcomeHealthSignature),
      );
      setRepairState({
        status: "error",
        message,
        failedHarnesses:
          error instanceof ProtectionRepairFlowError ? error.failedHarnesses : undefined,
      });
    } finally {
      runningRef.current = false;
    }
  }, [
    hasRepairableGaps,
    hasUnsupportedGaps,
    props.health.checks,
    props.onRepairProtection,
    props.repairHarnesses,
  ]);
  const connectHarness = props.connectHarness ?? defaultConnectHarness(props.repairHarness, props.repairHarnesses);
  const startRepair = useCallback(async () => {
    let gate: GuardApprovalGatePublicConfig | null = null;
    let gateKnown = true;
    try {
      gate = await fetchResolvedApprovalGate();
    } catch {
      gateKnown = false;
    }
    if (gate?.enabled) {
      setProofRequest({ gate, error: null });
      return;
    }
    await handleRepair({ mayRunFullRepair: gateKnown });
  }, [handleRepair]);
  const handleRepairClick = useCallback(() => {
    if (needsConnectedApp && props.onRepairHarness) {
      props.onRepairHarness(connectHarness);
      return;
    }
    void startRepair();
  }, [connectHarness, needsConnectedApp, props.onRepairHarness, startRepair]);
  const handleProofConfirm = useCallback((credentials: GuardRepairCredentials) => {
    if (proofRequest === null) return;
    const { gate } = proofRequest;
    setProofRequest(null);
    void handleRepair({ credentials, gate, mayRunFullRepair: true });
  }, [handleRepair, proofRequest]);
  const handleProofCancel = useCallback(() => setProofRequest(null), []);

  const handleRepairRef = useRef(handleRepair);
  handleRepairRef.current = handleRepair;
  const idle = repairState === null && proofRequest === null;
  useEffect(() => {
    if (!repairsAutomatically || !idle || !automaticRepairDue(currentGapSignature)) {
      setAutomaticSignature(null);
      return undefined;
    }
    setAutomaticSignature(currentGapSignature);
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    // Someone who protects Guard with an approval gate decides when it changes.
    // The same holds when Guard cannot say whether there is a gate.
    void fetchResolvedApprovalGate()
      .then((gate) => {
        if (cancelled) return;
        if (gate?.enabled) {
          setAutomaticSignature(null);
          return;
        }
        timer = setTimeout(() => {
          recordAutomaticRepair(currentGapSignature);
          setAutomaticSignature(null);
          void handleRepairRef.current({ mayRunFullRepair: true });
        }, AUTOMATIC_REPAIR_DELAY_MS);
      })
      .catch(() => {
        if (!cancelled) setAutomaticSignature(null);
      });
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [currentGapSignature, idle, repairsAutomatically]);

  const handleDetailsToggle = useCallback(() => {
    setDetailsOpen((open) => !open);
  }, []);
  useEffect(() => {
    setRepairState((state) => {
      if (state?.status !== "error" || !state.failedHarnesses) return state;
      const activeFailures = activeFailedHarnesses(state.failedHarnesses, repairHarnessList);
      if (activeFailures.length === state.failedHarnesses.length) return state;
      return { ...state, failedHarnesses: activeFailures };
    });
  }, [repairHarnessList]);

  useEffect(() => {
    setRepairOutcomeTracker((tracker) => resetRepairOutcomeTracker(tracker, currentGapSignature));
  }, [currentGapSignature]);

  if (gaps.length === 0) return null;
  const working = repairState?.status === "working" || automaticSignature === currentGapSignature;
  const failedHarnesses = repairState?.status === "error" ? repairState.failedHarnesses ?? [] : [];
  const onRepairHarness = props.onRepairHarness;
  let recoveryHeading = "Restore local protection";
  if (unsupportedOnly) {
    recoveryHeading = "Containment unavailable on this platform";
  } else if (hasUnsupportedGaps) {
    recoveryHeading = "Repair supported protection";
  }
  if (working) recoveryHeading = "Guard is repairing itself";
  let summary = recoverySummary(
    failCount,
    unknownCount,
    needsConnectedApp,
    repairableGaps
      .filter((check) => check.status === "fail")
      .map((check) => actionForCheck(check, props.repairHarness).label),
    unsupportedGaps.length,
  );
  if (unsupportedOnly) {
    summary = "Containment controls are unavailable on this platform. Guard remains fail-closed; no repair is available.";
  } else if (working) {
    summary = "You don't need to do anything. Guard repairs and rechecks every local protection layer.";
  } else if (repairState && !repairStalled) {
    summary = repairState.message;
  }

  return (
    <section
      id="protection-recovery"
      className="border-y border-brand-attention/20 bg-brand-attention/[0.04] px-4 py-4 sm:px-5"
    >
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0" aria-live="polite">
          <div className="flex items-center gap-2">
            {working ? (
              <HiMiniArrowPath
                className="h-4 w-4 shrink-0 animate-spin text-brand-blue motion-reduce:animate-none"
                aria-hidden="true"
              />
            ) : repairState?.status === "success" ? (
              <HiMiniCheckCircle className="h-4 w-4 shrink-0 text-emerald-500" aria-hidden="true" />
            ) : (
              <HiMiniWrenchScrewdriver className="h-4 w-4 shrink-0 text-brand-attention" aria-hidden="true" />
            )}
            <h2 className="text-sm font-semibold text-brand-dark">
              {recoveryHeading}
            </h2>
          </div>
          {repairStalled && !working ? null : <p className="mt-1 max-w-3xl text-sm text-slate-600">{summary}</p>}
        </div>
        {hasRepairableGaps && !repairStalled && !working ? (
          <ActionButton onClick={handleRepairClick}>
            {repairButtonLabel(repairState, needsConnectedApp, hasUnsupportedGaps)}
          </ActionButton>
        ) : null}
      </div>
      {repairStalled && !working ? (
        <StalledRepairPanel
          tracker={repairOutcomeTracker}
          repairableGaps={repairableGaps}
          repairHarness={props.repairHarness}
        />
      ) : null}
      <button
        type="button"
        onClick={handleDetailsToggle}
        aria-expanded={detailsOpen}
        className="mt-3 inline-flex items-center gap-1 text-xs font-medium text-brand-primary hover:underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2"
      >
        {hasRepairableGaps ? "View repair details" : "View protection details"}
        <HiMiniChevronDown
          className={`h-4 w-4 transition-transform ${detailsOpen ? "rotate-180" : ""}`}
          aria-hidden="true"
        />
      </button>
      {detailsOpen ? (
        <div className="mt-2">
          <ul className="border-t border-brand-attention/10">
            {gaps.map((check) => (
              <ProtectionGapItem
                key={check.check_id}
                action={actionForCheck(check, props.repairHarness)}
                check={check}
              />
            ))}
          </ul>
          {onRepairHarness && !working && failedHarnesses.length > 0 ? (
            <div className="flex flex-wrap gap-x-4 gap-y-1 pb-3">
              {failedHarnesses.map((harness) => (
                <HarnessSettingsLink key={harness} harness={harness} onOpen={onRepairHarness} />
              ))}
            </div>
          ) : null}
          <CloudPolicyRecovery cloudPolicy={props.cloudPolicy} />
        </div>
      ) : null}
      {proofRequest ? (
        <ApprovalProofModal
          title="Repair Guard"
          detail="Enter local approval proof before Guard repairs its daemon, hooks, and stale local state."
          confirmLabel="Repair Guard"
          approvalGate={proofRequest.gate}
          error={proofRequest.error}
          onCancel={handleProofCancel}
          onConfirm={handleProofConfirm}
        />
      ) : null}
    </section>
  );
}
