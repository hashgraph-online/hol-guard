import { useCallback, useState } from "react";
import { ActionButton, Tag } from "./approval-center-primitives";
import { ApprovalProofModal } from "./approval-proof-modal";
import { repairProofRejected } from "./automatic-protection-repair";
import {
  GuardRepairRequestError,
  runGuardRepair,
  type GuardRepairCredentials,
  type GuardRepairReport,
  type GuardRepairStep,
} from "./guard-repair-api";
import { repairApprovalCenter } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { fetchResolvedApprovalGate } from "./use-resolved-approval-gate";

type StepTone = "green" | "blue" | "attention" | "slate";

export function stepNeedsAttention(step: GuardRepairStep): boolean {
  return step.needs_attention.length > 0;
}

export function repairAttentionTitles(steps: GuardRepairStep[]): string[] {
  return steps.filter(stepNeedsAttention).map((step) => step.title);
}

export function repairStepTone(step: GuardRepairStep): StepTone {
  if (step.status === "error" || stepNeedsAttention(step) || step.budget_exhausted) return "attention";
  if (step.status === "changed") return "green";
  if (step.status === "planned") return "blue";
  return "slate";
}

export function repairStepLabel(step: GuardRepairStep): string {
  if (step.status === "error") return "Failed";
  // A step that fixed some apps and left others broken is not simply "Fixed":
  // the part it could not settle is the part the user came here for.
  if (stepNeedsAttention(step)) return "Needs you";
  if (step.budget_exhausted) return "Not finished";
  if (step.status === "changed") return "Fixed";
  if (step.status === "planned") return "Needs repair";
  if (step.status === "skipped") return "Skipped";
  return "Healthy";
}

export function repairHeadline(report: GuardRepairReport): string {
  if (report.status === "partial") {
    if (report.steps.some((step) => step.status === "error")) {
      return "Some repair steps failed. Run Repair Guard again, or run `hol-guard repair` in a terminal.";
    }
    // Repair reports "partial" for a step that needs the user as well as for
    // one that failed. Only the second is worth another run; telling the user
    // to repair again when nothing failed sends them round a loop that ends
    // where it started. A step that ran out of budget is the exception: it
    // left work another run picks up.
    const waiting = repairAttentionTitles(report.steps);
    const named = waiting.length > 0 ? ` Still waiting on you: ${waiting.join(", ")}.` : "";
    if (report.steps.some((step) => step.budget_exhausted)) {
      return `No repair step failed. Run Repair Guard again to continue the cleanup it could not finish.${named}`;
    }
    if (waiting.length === 0 && report.steps.some((step) => step.status === "skipped")) {
      return "Guard ran the repair but could not confirm every step. Run `hol-guard doctor` in a terminal to see why.";
    }
    return `No repair step failed, and running repair again reaches the same answer.${named}`;
  }
  if (report.status === "repaired") return "Guard was repaired. Restart any coding-agent session that was blocked.";
  if (report.status === "needs_repair") return "Guard found problems to repair.";
  return "Nothing needed repair.";
}

/**
 * Adds the check for a stale approval link. The full repair leaves it out,
 * because Guard answers that one apart from the other steps.
 */
export function withApprovalLinkStep(report: GuardRepairReport, cleared: string[] | null): GuardRepairReport {
  const step = { step: "approval_links", title: "Approval links", needs_attention: [], budget_exhausted: false };
  if (cleared === null) {
    return {
      ...report,
      status: "partial",
      steps: [...report.steps, { ...step, status: "error", summary: "Guard could not check its approval links." }],
    };
  }
  // Guard drops the saved link location every time; only the rest means something was wrong.
  if (cleared.every((item) => item === "locator")) {
    return { ...report, steps: [...report.steps, { ...step, status: "ok", summary: "Checked." }] };
  }
  return {
    ...report,
    status: report.status === "healthy" ? "repaired" : report.status,
    steps: [...report.steps, { ...step, status: "changed", summary: "Cleared outdated approval link details." }],
  };
}

/** Steps that changed something or still need something. */
export function repairStepMatters(step: GuardRepairStep): boolean {
  return stepNeedsAttention(step) || step.budget_exhausted || !["ok", "skipped"].includes(step.status);
}

function RepairStepItems({ steps }: { steps: GuardRepairStep[] }) {
  return (
    <ul className="divide-y divide-slate-100" aria-label="Repair steps">
      {steps.map((step) => (
        <li key={step.step} className="flex flex-wrap items-start justify-between gap-x-3 gap-y-1 py-2">
          <div className="min-w-0 flex-1">
            <p className="text-sm font-medium text-brand-dark">{step.title}</p>
            <p className="break-words text-xs text-slate-600">{step.summary}</p>
          </div>
          <Tag tone={repairStepTone(step)}>{repairStepLabel(step)}</Tag>
        </li>
      ))}
    </ul>
  );
}

function QuietSteps({ steps, label }: { steps: GuardRepairStep[]; label: string }) {
  if (steps.length === 0) return null;
  return (
    <details className="py-1">
      <summary className="cursor-pointer py-3 text-sm font-medium text-brand-dark">
        {steps.length} {label}
      </summary>
      <RepairStepItems steps={steps} />
    </details>
  );
}

export function GuardRepairStepList({ steps }: { steps: GuardRepairStep[] }) {
  if (steps.length === 0) return null;
  const shown = steps.filter(repairStepMatters);
  const quiet = steps.filter((step) => !repairStepMatters(step));
  const healthy = quiet.filter((step) => step.status === "ok");
  const skipped = quiet.filter((step) => step.status === "skipped");
  return (
    <div>
      {shown.length > 0 ? <RepairStepItems steps={shown} /> : null}
      <QuietSteps steps={skipped} label={skipped.length === 1 ? "check was skipped" : "checks were skipped"} />
      <QuietSteps steps={healthy} label={healthy.length === 1 ? "check needed no repair" : "checks needed no repair"} />
    </div>
  );
}

type RepairPhase =
  | { kind: "idle" }
  | { kind: "proof"; gate: GuardApprovalGatePublicConfig | null; error: string | null }
  | { kind: "working" }
  | { kind: "done"; report: GuardRepairReport }
  | { kind: "error"; message: string };

type GuardRepairControlProps = {
  /** Extra copy shown above the button. */
  description?: string;
  buttonVariant?: "primary" | "secondary" | "outline";
  onFinished?: (report: GuardRepairReport) => void;
};

export function GuardRepairControl({
  description,
  buttonVariant = "secondary",
  onFinished,
}: GuardRepairControlProps) {
  const [phase, setPhase] = useState<RepairPhase>({ kind: "idle" });

  const run = useCallback(
    async (credentials?: GuardRepairCredentials, gate: GuardApprovalGatePublicConfig | null = null) => {
      setPhase({ kind: "working" });
      try {
        const repaired = await runGuardRepair({ credentials });
        // Runs second, so an approval gate has already accepted the proof.
        const links = await repairApprovalCenter().catch(() => null);
        const report = withApprovalLinkStep(repaired, links === null ? null : links.cleared);
        setPhase({ kind: "done", report });
        onFinished?.(report);
      } catch (error) {
        // Outdated approval links can be what stops the repair. Without a gate
        // there is no proof to wait for, so clear them for the next try. A
        // refusal can mean a gate was turned on since, and then they stay.
        if (gate?.enabled === false && !repairProofRejected(error)) await repairApprovalCenter().catch(() => null);
        const message = error instanceof Error ? error.message : "Guard could not run repair.";
        if (error instanceof GuardRepairRequestError && gate?.enabled && error.status >= 400 && error.status < 500) {
          setPhase({ kind: "proof", gate, error: message });
          return;
        }
        setPhase({ kind: "error", message });
      }
    },
    [onFinished],
  );

  const handleStart = useCallback(async () => {
    setPhase({ kind: "working" });
    let gate: GuardApprovalGatePublicConfig | null = null;
    try {
      gate = await fetchResolvedApprovalGate();
    } catch {
      setPhase({ kind: "error", message: "Guard could not check the approval gate. Try again." });
      return;
    }
    if (gate?.enabled) {
      setPhase({ kind: "proof", gate, error: null });
      return;
    }
    await run(undefined, gate);
  }, [run]);

  const handleConfirm = useCallback(
    (credentials: GuardRepairCredentials) => {
      if (phase.kind !== "proof") return;
      void run(credentials, phase.gate);
    },
    [phase, run],
  );

  const handleCancel = useCallback(() => setPhase({ kind: "idle" }), []);
  const handleStartClick = useCallback(() => {
    void handleStart();
  }, [handleStart]);

  const working = phase.kind === "working";
  return (
    <div className="space-y-3">
      {description ? <p className="text-xs text-slate-500">{description}</p> : null}
      <div>
        <ActionButton onClick={handleStartClick} disabled={working} variant={buttonVariant}>
          {working ? "Repairing…" : "Repair Guard"}
        </ActionButton>
      </div>
      <div aria-live="polite">
        {phase.kind === "done" ? (
          <div className="space-y-2">
            <p className="text-sm font-medium text-brand-dark">{repairHeadline(phase.report)}</p>
            <GuardRepairStepList steps={phase.report.steps} />
          </div>
        ) : null}
        {phase.kind === "error" ? (
          <p role="alert" className="text-sm text-brand-attention-text">{phase.message}</p>
        ) : null}
      </div>
      {phase.kind === "proof" ? (
        <ApprovalProofModal
          title="Repair Guard"
          detail="Enter local approval proof before Guard repairs its daemon, hooks, and stale local state."
          confirmLabel="Repair Guard"
          approvalGate={phase.gate}
          error={phase.error}
          onCancel={handleCancel}
          onConfirm={handleConfirm}
        />
      ) : null}
    </div>
  );
}
