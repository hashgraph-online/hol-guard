import { useEffect, useState } from "react";
import { HiMiniClipboard, HiMiniClipboardDocumentCheck, HiMiniExclamationTriangle, HiMiniInformationCircle } from "react-icons/hi2";

import { ApprovalProofModal } from "../../approval-proof-modal";
import type { EffectiveExtensionControls } from "../../extension-controls-api";
import { useAutomaticRetry } from "../../use-automatic-retry";

export type AuthorityNoticeAction =
  | { kind: "repair" }
  | { kind: "acknowledge" }
  | { kind: "configure-approval" }
  | { kind: "none" };

type AuthorityNoticeView = {
  tone: "warning" | "info";
  title: string;
  body: string;
  action: AuthorityNoticeAction;
  actionLabel: string | null;
  actionDetail: string | null;
  command: string;
  commandLabel: string;
  terminalSummary: string;
};

const DEFAULT_TERMINAL_COMMANDS = {
  enroll: "hol-guard command controls enroll",
  recover_authority: "hol-guard command controls recover-authority",
} as const;

const COPY_LABELS = {
  idle: "Copy command",
  copied: "Command copied",
  failed: "Copy failed",
} as const;

const GATE_SETUP_SUFFIX = " Enable Ask for proof and set an Approval password in Settings > Approval gate, then return here.";

/**
 * The single surface for every protection-authority state that needs the
 * operator's attention. Every state gets a plain-language cause and exactly
 * one path forward: a proof-bound dashboard action where the daemon supports
 * it, or the terminal command with a copy button where it does not. The page
 * rechecks by itself, so no state needs a button for that.
 */
function authorityNoticeView(
  health: EffectiveExtensionControls["health"],
  approvalGateReady: boolean | null,
  terminalCommands: EffectiveExtensionControls["terminal_commands"] | undefined,
  approvalConfigured: boolean,
): AuthorityNoticeView {
  const commands = terminalCommands ?? DEFAULT_TERMINAL_COMMANDS;
  const terminalName = terminalCommands?.shell === "powershell" ? "PowerShell" : "your terminal";
  switch (health) {
    case "tampered":
    case "recovery-required": {
      const gateBlocked = approvalGateReady === false;
      return {
        tone: "warning",
        title: "Protection needs repair",
        body: `Guard found a problem with this device's trusted protection settings and is staying fail-safe. Protection changes stay locked until the settings are rebuilt with your approval. Commands keep being checked in the meantime.${gateBlocked ? ` Rebuilding needs your approval password, and local approval is not ready on this device.${GATE_SETUP_SUFFIX}` : ""}`,
        action: gateBlocked ? { kind: "configure-approval" } : { kind: "repair" },
        actionLabel: gateBlocked ? "Set up approval" : "Repair protection",
        actionDetail: "Rebuilding the trusted settings needs your approval password. Guard verifies the repair before protection changes unlock again.",
        command: commands.recover_authority,
        commandLabel: "Repair from the terminal",
        terminalSummary: gateBlocked ? `Run this in ${terminalName} to rebuild the trusted settings.` : `Run this in ${terminalName}. It does the same repair as the button above.`,
      };
    }
    case "degraded-unacknowledged": {
      const gateBlocked = approvalGateReady === false;
      return {
        tone: "warning",
        title: "Protection is limited",
        body: `Guard cannot fully verify the trusted protection settings and is staying fail-safe until that is resolved. Acknowledging records the limited state honestly — it does not restore full protection.${gateBlocked ? ` Acknowledging needs your approval password, and local approval is not ready on this device.${GATE_SETUP_SUFFIX}` : ""}`,
        action: gateBlocked ? { kind: "configure-approval" } : { kind: "acknowledge" },
        actionLabel: gateBlocked ? "Set up approval" : "Acknowledge limited state",
        actionDetail: "Acknowledging the limited state needs your approval password. Guard keeps protecting fail-safe afterwards.",
        command: commands.recover_authority,
        commandLabel: "Repair from the terminal",
        terminalSummary: `A full repair runs from ${terminalName}.`,
      };
    }
    case "degraded-acknowledged": {
      const gateBlocked = approvalGateReady === false;
      return {
        tone: "warning",
        title: "Protection is limited",
        body: `The limited state is acknowledged. Guard keeps protection changes locked until the trusted settings are rebuilt from this device's terminal. Commands keep being checked in the meantime.${gateBlocked ? ` The rebuild needs your approval password, and local approval is not ready on this device.${GATE_SETUP_SUFFIX}` : ""}`,
        action: gateBlocked ? { kind: "configure-approval" } : { kind: "none" },
        actionLabel: gateBlocked ? "Set up approval" : null,
        actionDetail: null,
        command: commands.recover_authority,
        commandLabel: "Repair from the terminal",
        terminalSummary: `Run this in ${terminalName} to rebuild the trusted settings.`,
      };
    }
    default:
      if (approvalGateReady === null) {
        return {
          tone: "info",
          title: "Checking approval setup",
          body: "Guard is checking whether this device is ready to enroll trusted protection settings. The next step appears here when the check finishes.",
          action: { kind: "none" },
          actionLabel: null,
          actionDetail: null,
          command: "",
          commandLabel: "",
          terminalSummary: "",
        };
      }
      if (!approvalGateReady) {
        return {
          tone: "info",
          title: approvalConfigured ? "Local approval is off" : "Set up local approval",
          body: approvalConfigured
            ? "Enable local approval to change extension permissions. Your password stays on this device; Guard Cloud is not required."
            : "Choose a password to protect changes to extension permissions. It stays on this device; Guard Cloud is not required.",
          action: { kind: "configure-approval" },
          actionLabel: "Open approval settings",
          actionDetail: null,
          command: "",
          commandLabel: "",
          terminalSummary: "",
        };
      }
      return {
        tone: "info",
        title: "Finish extension setup",
        body: "Guard is already checking commands locally. One command saves this device's trusted extension settings.",
        action: { kind: "none" },
        actionLabel: null,
        actionDetail: null,
        command: commands.enroll,
        commandLabel: "Enroll from the terminal",
        terminalSummary: `Run this in ${terminalName} to create the trusted settings.`,
      };
  }
}

export function ProtectionAuthorityNotice(props: {
  effective: EffectiveExtensionControls;
  busy?: boolean;
  error?: string | null;
  status?: string | null;
  approvalGate: Parameters<typeof ApprovalProofModal>[0]["approvalGate"];
  onAction: (kind: "repair" | "acknowledge", credentials: { approval_password?: string; approval_totp_code?: string }) => void;
  /** Quiet recheck. Runs by itself while the notice is shown and nothing is being approved. */
  onCheckAgain: () => Promise<void> | void;
  onOpenApprovalSettings: () => void;
}) {
  const health = props.effective.health;
  const approvalGateReady = props.approvalGate === null
    ? null
    : props.approvalGate.configured && props.approvalGate.enabled;
  const view = authorityNoticeView(health, approvalGateReady, props.effective.terminal_commands, props.approvalGate?.configured === true);
  const [proofOpen, setProofOpen] = useState(false);
  const [pendingAction, setPendingAction] = useState<"repair" | "acknowledge" | null>(null);
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
  // A success status means the action completed and the workspace reloaded;
  // close the proof modal so the confirmation is visible on the page.
  useEffect(() => {
    if (props.status) setProofOpen(false);
  }, [props.status]);
  // The approval setup can change while the form is open and take the form away with it.
  const actionNeedsProof = view.action.kind === "repair" || view.action.kind === "acknowledge";
  useEffect(() => {
    if (!actionNeedsProof) setProofOpen(false);
  }, [actionNeedsProof]);
  useAutomaticRetry(health === "protected" || props.busy || (proofOpen && actionNeedsProof) ? undefined : props.onCheckAgain);
  if (health === "protected") return null;
  const gatePending = props.approvalGate === null;

  const copyCommand = async () => {
    try {
      await navigator.clipboard.writeText(view.command);
      setCopyState("copied");
    } catch {
      setCopyState("failed");
    }
  };

  // The button does the same repair, so the command is only worth showing once that is not enough.
  const showCommand = view.command !== "" && (view.action.kind !== "repair" || Boolean(props.error));
  const commandText = <code className="block min-w-0 flex-1 select-all overflow-x-auto rounded-lg border border-slate-200 bg-white px-3 py-2 font-mono text-xs text-brand-dark">{view.command}</code>;
  // Next to another action the command stays plain text, so the notice never shows two buttons.
  const commandRow = <div className="mt-2 flex max-w-3xl flex-col gap-2 sm:flex-row sm:items-center">
    {commandText}
    <button
      type="button"
      onClick={() => { void copyCommand(); }}
      className="inline-flex min-h-11 shrink-0 items-center justify-center gap-2 rounded-xl border border-slate-200 bg-white px-4 text-sm font-semibold text-brand-blue hover:border-brand-blue/40"
    >{copyState === "copied" ? <HiMiniClipboardDocumentCheck className="size-4" aria-hidden="true" /> : <HiMiniClipboard className="size-4" aria-hidden="true" />}<span aria-live="polite">{COPY_LABELS[copyState]}</span></button>
  </div>;

  const warning = view.tone === "warning";
  const panelClass = warning
    ? "border border-amber-200 bg-amber-50"
    : "border border-brand-blue/25 bg-[rgba(85,153,254,0.06)]";

  return <section aria-labelledby="protection-authority-notice-heading" className={`mb-6 mt-4 rounded-2xl p-5 sm:p-6 ${panelClass}`}>
    <div className="flex items-start gap-3">
      {warning
        ? <HiMiniExclamationTriangle className="mt-0.5 size-5 shrink-0 text-amber-600" aria-hidden="true" />
        : <HiMiniInformationCircle className="mt-0.5 size-5 shrink-0 text-brand-blue" aria-hidden="true" />}
      <div className="min-w-0 flex-1">
        <h2 id="protection-authority-notice-heading" className={`text-base font-semibold ${warning ? "text-amber-950" : "text-brand-dark"}`}>{view.title}</h2>
        <p className={`mt-1 max-w-3xl text-sm leading-6 ${warning ? "text-amber-950/90" : "text-brand-dark/80"}`}>{view.body}</p>
        {view.actionLabel && view.action.kind !== "none" ? <button
          type="button"
          aria-busy={props.busy}
          disabled={props.busy || gatePending}
          onClick={() => {
            if (view.action.kind === "configure-approval") {
              props.onOpenApprovalSettings();
              return;
            }
            setPendingAction(view.action.kind === "repair" ? "repair" : "acknowledge");
            setProofOpen(true);
          }}
          className="mt-4 inline-flex min-h-11 items-center rounded-xl bg-brand-blue px-4 text-sm font-semibold text-white hover:bg-brand-dark disabled:opacity-60"
        >{gatePending && !props.error ? "Loading approval settings…" : view.actionLabel}</button> : null}
        {props.busy ? <p role="status" className={`mt-3 text-sm font-medium ${warning ? "text-amber-950" : "text-brand-dark"}`}>{pendingAction === "acknowledge" ? "Confirming the limited state…" : "Repairing local protection…"}</p> : null}
        {props.error ? <p role="alert" className="mt-3 rounded-xl border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800">{props.error}</p> : null}
        {props.status ? <p role="status" className="mt-3 text-sm font-medium text-brand-dark">{props.status}</p> : null}
        {showCommand && view.action.kind === "none" ? <div className="mt-3">
          <p className={`text-sm leading-6 ${warning ? "text-amber-950/80" : "text-brand-dark/70"}`}>{view.terminalSummary} This page updates when it is done.</p>
          {commandRow}
        </div> : null}
        {showCommand && view.action.kind !== "none" ? <details className="mt-4">
          <summary className={`cursor-pointer text-sm font-semibold ${warning ? "text-amber-950" : "text-brand-dark"}`}>{view.commandLabel}</summary>
          <p className={`mt-2 text-sm leading-6 ${warning ? "text-amber-950/80" : "text-brand-dark/70"}`}>{view.terminalSummary}</p>
          <div className="mt-2 max-w-3xl">{commandText}</div>
        </details> : null}
      </div>
    </div>
    {proofOpen && (view.action.kind === "repair" || view.action.kind === "acknowledge") ? <ApprovalProofModal
      title={view.action.kind === "repair" ? "Repair protection" : "Acknowledge limited state"}
      detail={view.actionDetail ?? ""}
      confirmLabel={view.actionLabel ?? "Confirm"}
      approvalGate={props.approvalGate}
      busy={props.busy}
      error={props.error}
      onCancel={() => { if (!props.busy) setProofOpen(false); }}
      onConfirm={(credentials) => { props.onAction(view.action.kind === "repair" ? "repair" : "acknowledge", credentials); }}
    /> : null}
  </section>;
}
