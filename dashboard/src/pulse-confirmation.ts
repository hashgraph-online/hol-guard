import type { GuardPulseConfirmation, GuardPulseSettingsPayload } from "./guard-types";

/** Enrollment is committed. Present the one-time code independently of any settings update. */
export function presentPulseConfirmation(
  confirmation: GuardPulseConfirmation,
  showRecovery: (code: string) => void,
  applySettings: (payload: GuardPulseSettingsPayload) => void,
  refreshFailed: () => void,
): string {
  const { pulse_recovery_code: recovery, ...settings } = confirmation;
  showRecovery(recovery);
  try {
    applySettings(settings);
  } catch {
    // Never return to setup or expose the code through an error or log.
    refreshFailed();
  }
  return recovery;
}
