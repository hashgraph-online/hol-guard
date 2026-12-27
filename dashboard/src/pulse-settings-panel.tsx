import { useCallback, useEffect, useId, useRef, useState, type ChangeEvent } from "react";
import { ActionButton, SectionLabel, Tag } from "./approval-center-primitives";
import { disableApprovalGatePulse, recoverApprovalGatePulse, setApprovalGatePulseShowCommand } from "./guard-api";
import type { GuardApprovalGatePublicConfig, GuardPulseSettingsPayload } from "./guard-types";
import { presentPulseDisabled } from "./pulse-confirmation";
import { PulseSetupModal, pulseCooldownLabel } from "./pulse-setup-modal";
import { SettingsToggleRow } from "./settings/settings-row-primitives";

export { PULSE_SITE_URL, pulseCooldownLabel } from "./pulse-setup-modal";

type Step = "closed" | "setup" | "recover";
export type PulseRefreshState = "on" | "off" | null;

export const PULSE_SHOW_COMMAND_LABEL = "Show the command in the YID app";
export const PULSE_SHOW_COMMAND_HINT =
  "Off: the YID app shows only the program name, for example rm. Changing this asks the YID app first.";
/** Shown before the user opts in, so the choice is informed. */
export const PULSE_SHOW_COMMAND_NOTICE =
  "Turning this on sends the command an agent wants to run to Yanez Pulse, so the YID app can show it before you approve. Guard hides the secrets and user folders it recognises (tokens, passwords, keys, your home folder shown as ~), but this filtering is best-effort and cannot catch every secret.";

/** Off by default: the command shows only after the user opted in. */
export function pulseShowsCommand(gateConfig: GuardApprovalGatePublicConfig | null): boolean {
  return gateConfig?.pulse_show_command === true;
}

type PulseSettingsPanelProps = {
  gateConfig: GuardApprovalGatePublicConfig | null;
  savedGateConfig: GuardApprovalGatePublicConfig | null;
  onSettingsPayload: (payload: GuardPulseSettingsPayload) => void;
  refreshRequired: PulseRefreshState;
  onRefreshRequired: (state: "on" | "off") => void;
  onSetupOpenChange?: (open: boolean) => void;
};

const INPUT_CLASS =
  "mt-1 min-h-9 w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-sm text-brand-dark focus:border-brand-blue focus:outline-none focus:ring-2 focus:ring-brand-blue/20";

/** Settings > Approval gate > Yanez Pulse: the third factor beside the password and the authenticator. */
export function PulseSettingsPanel({ gateConfig, savedGateConfig, onSettingsPayload, refreshRequired, onRefreshRequired, onSetupOpenChange }: PulseSettingsPanelProps) {
  const id = useId();
  const pulseEnabled = gateConfig?.pulse_enabled === true;
  const wasConfigured = savedGateConfig?.configured === true;
  const gateActive = savedGateConfig?.enabled === true;
  const totpEnabled = gateConfig?.totp_enabled === true;
  const [step, setStep] = useState<Step>("closed");
  const [password, setPassword] = useState("");
  const [recoveryCode, setRecoveryCode] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const cancelWait = useRef<AbortController | null>(null);
  const [waitingFor, setWaitingFor] = useState<"disable" | "show-command" | null>(null);
  const [confirmingShowCommand, setConfirmingShowCommand] = useState(false);
  const running = useRef(false);

  // Leaving the page stops waiting for the YID app.
  useEffect(() => () => cancelWait.current?.abort(), []);
  useEffect(() => onSetupOpenChange?.(step === "setup"), [onSetupOpenChange, step]);

  const reset = useCallback(() => {
    setStep("closed");
    setPassword("");
    setRecoveryCode("");
    setError(null);
  }, []);

  const finishDisable = useCallback((payload: GuardPulseSettingsPayload) => {
    presentPulseDisabled(payload, reset, onSettingsPayload, () => onRefreshRequired("off"));
  }, [onSettingsPayload, onRefreshRequired, reset]);

  const run = useCallback(async (action: () => Promise<void>) => {
    if (running.current || refreshRequired) return;
    running.current = true;
    setPending(true);
    setError(null);
    try {
      await action();
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Pulse request failed.");
    } finally {
      running.current = false;
      setPending(false);
    }
  }, [refreshRequired]);

  /** Run a change that waits on the YID app; Cancel stops waiting. */
  const runWithCancel = useCallback(
    (kind: "disable" | "show-command", change: (signal: AbortSignal) => Promise<GuardPulseSettingsPayload>) => run(async () => {
      const controller = new AbortController();
      cancelWait.current = controller;
      setWaitingFor(kind);
      try {
        const payload = await change(controller.signal);
        if (kind === "disable") {
          finishDisable(payload);
        } else {
          onSettingsPayload(payload);
          reset();
        }
      } finally {
        cancelWait.current = null;
        setWaitingFor(null);
      }
    }),
    [finishDisable, onSettingsPayload, reset, run],
  );

  const handleDisable = useCallback(() => runWithCancel("disable", disableApprovalGatePulse), [runWithCancel]);

  const saveShowCommand = useCallback(
    (show: boolean) => runWithCancel("show-command", (signal) => setApprovalGatePulseShowCommand(show, signal)),
    [runWithCancel],
  );

  // Turning it on is an informed opt-in: explain first. Turning it off is immediate.
  const handleShowCommand = useCallback((show: boolean) => {
    if (show) {
      setConfirmingShowCommand(true);
      return;
    }
    void saveShowCommand(false);
  }, [saveShowCommand]);

  const handleRecover = useCallback(() => run(async () => {
    finishDisable(await recoverApprovalGatePulse({ approval_password: password, pulse_recovery_code: recoveryCode.trim() }));
  }), [finishDisable, password, recoveryCode, run]);

  const field = (label: string, value: string, onChange: (value: string) => void) => (
    <label className="block" htmlFor={`${id}-${label}`}>
      <span className="text-xs font-medium text-slate-500">{label}</span>
      <input
        id={`${id}-${label}`}
        type="password"
        autoComplete="off"
        spellCheck={false}
        value={value}
        onChange={(event: ChangeEvent<HTMLInputElement>) => onChange(event.target.value)}
        className={INPUT_CLASS}
      />
    </label>
  );

  const canManage = !refreshRequired && gateActive;
  let statusLabel = "Not connected";
  if (pulseEnabled) statusLabel = "Enabled";
  if (refreshRequired) statusLabel = "Refresh required";
  let warning = error;
  if (refreshRequired === "on") warning = "Pulse is on. Reload this page to see the updated settings.";
  if (refreshRequired === "off") warning = "Pulse is off. Reload this page to see the updated settings.";

  return (
    <div className="overflow-hidden rounded-xl border border-brand-blue/15 bg-white">
      <div className="flex items-center justify-between gap-2">
        <div className="px-4 py-3">
          <SectionLabel>Yanez Pulse</SectionLabel>
          <p className="mt-1 max-w-xl text-xs leading-5 text-slate-500">
            Approve in the YID app with a face scan instead of a password or authenticator code.
          </p>
        </div>
        <div className="px-4">
          <Tag tone={pulseEnabled && !refreshRequired ? "green" : "slate"}>{statusLabel}</Tag>
        </div>
      </div>
      <div className="space-y-3 border-t border-slate-100 bg-slate-50/50 px-4 py-3">
        {!refreshRequired && !gateActive ? (
          <p className="text-xs leading-5 text-slate-500">
            {wasConfigured
              ? "Turn on Ask for proof to manage Yanez Pulse."
              : "Set an approval password first, then connect Yanez Pulse to approve with a face scan."}
          </p>
        ) : null}
        {canManage && pulseEnabled && step === "closed" ? (
          <>
            <p className="text-xs leading-5 text-slate-600">
              Cooldown:{" "}
              {pulseCooldownLabel(gateConfig?.pulse_cooldown_seconds ?? 0)}. Changes to Guard itself always ask again.
            </p>
            <SettingsToggleRow
              label={PULSE_SHOW_COMMAND_LABEL}
              description={PULSE_SHOW_COMMAND_HINT}
              checked={pulseShowsCommand(gateConfig)}
              disabled={pending || confirmingShowCommand}
              onChange={handleShowCommand}
            />
            {confirmingShowCommand ? (
              <div role="alertdialog" aria-label="Share commands with the YID app?" className="space-y-2 rounded-lg border border-brand-blue/20 bg-white px-3 py-2">
                <p className="text-xs leading-5 text-slate-600">{PULSE_SHOW_COMMAND_NOTICE}</p>
                <div className="flex flex-wrap gap-2">
                  <ActionButton
                    disabled={pending}
                    onClick={() => {
                      setConfirmingShowCommand(false);
                      void saveShowCommand(true);
                    }}
                  >
                    Turn on and approve in the YID app
                  </ActionButton>
                  <ActionButton variant="outline" disabled={pending} onClick={() => setConfirmingShowCommand(false)}>Keep it off</ActionButton>
                </div>
              </div>
            ) : null}
            {waitingFor === "show-command" ? (
              <p role="status" className="text-xs text-slate-600">Approve this change in the YID app…</p>
            ) : null}
            <div className="flex flex-wrap gap-2">
              <ActionButton variant="outline" disabled={pending} onClick={handleDisable}>
                {waitingFor === "disable" ? "Waiting for the YID app…" : "Turn off Pulse"}
              </ActionButton>
              {pending ? (
                <ActionButton variant="outline" onClick={() => cancelWait.current?.abort()}>Cancel</ActionButton>
              ) : (
                <ActionButton variant="outline" onClick={() => setStep("recover")}>Lost the YID app?</ActionButton>
              )}
            </div>
          </>
        ) : null}
        {canManage && !pulseEnabled ? (
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="max-w-xl space-y-1">
              <p className="text-sm font-medium text-brand-dark">Approve from your phone without typing a password or code.</p>
              <p className="text-xs text-slate-500">
                Setup opens a guided flow for password confirmation, then asks for an agent key from the YID app.
              </p>
            </div>
            <ActionButton variant="outline" onClick={() => setStep("setup")}>Set up Pulse</ActionButton>
          </div>
        ) : null}

        {/* Keep the one-time code mounted until saved, even when settings need refresh. */}
        {step === "setup" ? (
          <PulseSetupModal
            totpEnabled={totpEnabled}
            onSettingsPayload={onSettingsPayload}
            onRefreshRequired={() => onRefreshRequired("on")}
            onClose={reset}
          />
        ) : null}

        {!refreshRequired && step === "recover" ? (
          <div className="space-y-3">
            <p className="text-xs leading-5 text-slate-600">Enter your approval password and the recovery code you saved when you set up Pulse.</p>
            {field("Approval password", password, setPassword)}
            {field("Recovery code", recoveryCode, setRecoveryCode)}
            <div className="flex gap-2">
              <ActionButton disabled={pending || !password || !recoveryCode.trim()} onClick={handleRecover}>Turn off Pulse</ActionButton>
              <ActionButton variant="outline" disabled={pending} onClick={reset}>Cancel</ActionButton>
            </div>
          </div>
        ) : null}

        {warning ? (
          <p role="alert" className="rounded-lg border border-brand-attention/20 bg-brand-attention/[0.06] px-3 py-2 text-sm text-brand-attention">{warning}</p>
        ) : null}
      </div>
    </div>
  );
}
