import { ExtensionControlApiError } from "../extension-controls-api";

export const DEFAULT_AUTHORITY_RECOVERY_COMMAND = "hol-guard command controls recover-authority";

export function requiresExtensionRecoveryApproval(error: unknown): boolean {
  return error instanceof ExtensionControlApiError &&
    (error.code === "approval_required" || error.code?.startsWith("approval_gate_") === true);
}

/**
 * Never surface a raw protocol code for authority actions. Every failure gets
 * a plain-language cause and a next step so the operator is never stuck.
 */
export function authorityActionErrorMessage(
  error: unknown,
  recoveryCommand?: string,
  recoveryShell?: "powershell",
): string {
  const command = recoveryCommand ?? DEFAULT_AUTHORITY_RECOVERY_COMMAND;
  const terminalName = recoveryShell === "powershell" ? "PowerShell" : "your terminal";
  if (error instanceof ExtensionControlApiError) {
    if (error.code === "authority_not_recoverable") {
      return `Guard could not start this repair because the protection state changed underneath it. Guard reloaded the latest status. If protection still needs attention, run \`${command}\` in ${terminalName}.`;
    }
    if (error.code === "authority_recovery_failed" || error.code === "authority_recovery_incomplete") {
      return `Guard started the repair but could not verify a fully protected state. Protection stays fail-safe. Try again, or run \`${command}\` in ${terminalName}.`;
    }
    if (error.code === "authority_not_degraded") {
      return "The limited state already changed. Guard reloaded the latest status.";
    }
    if (requiresExtensionRecoveryApproval(error)) {
      return "Guard needs your approval password to continue. Enter it and try again.";
    }
  }
  return error instanceof Error && error.message && !/^authority_|^approval_/.test(error.message)
    ? error.message
    : `Guard could not complete this action. Local protection continues. Try again, or run \`${command}\` in ${terminalName}.`;
}
