import type { GuardApprovalGatePublicConfig, GuardPulseConfirmation, GuardPulseSettingsPayload } from "./guard-types";
import { presentPulseConfirmation, presentPulseDisabled } from "./pulse-confirmation";

function assert(condition: boolean, message: string): void {
  if (!condition) throw new Error(message);
}

function committedPulseDisableClosesProofEvenIfSettingsFail(): void {
  const gate = { pulse_enabled: false } as GuardApprovalGatePublicConfig;
  const reduced = { approval_gate: gate };
  const full = { guard_home: "/synthetic", config_path: "/synthetic/config", settings: { approval_gate: gate } } as GuardPulseSettingsPayload;
  for (const payload of [reduced, full]) {
    for (const throws of [false, true]) {
      const events: string[] = [];
      presentPulseDisabled(
        payload,
        () => events.push("clear"),
        (settings) => {
          assert(settings === payload, "PULSE-19: use the committed reply, not a reconstructed gate");
          events.push("apply");
          if (throws) throw new Error("synthetic view failure");
        },
        () => events.push("warn"),
      );
      assert(events.join(",") === (throws ? "clear,apply,warn" : "clear,apply"),
        "PULSE-19: clear the spent proof before applying either reply, with no retry");
    }
  }
}

function committedPulseCodeSurvivesSettingsFailure(): void {
  const gate = { pulse_enabled: true } as GuardApprovalGatePublicConfig;
  const reduced = { approval_gate: gate, pulse_recovery_code: "synthetic-once" };
  const full = {
    guard_home: "/synthetic",
    config_path: "/synthetic/config",
    settings: { approval_gate: gate },
    pulse_recovery_code: "synthetic-once",
  } as GuardPulseConfirmation;
  for (const confirmation of [reduced, full]) {
    for (const throws of [false, true]) {
      const events: string[] = [];
      const result = presentPulseConfirmation(
        confirmation,
        (code) => {
          assert(code === "synthetic-once", "PULSE-18: the one-time code is preserved");
          events.push("show");
        },
        (settings) => {
          assert(!("pulse_recovery_code" in settings), "PULSE-18: the code never enters settings state");
          const applied = "settings" in settings ? settings.settings.approval_gate : settings.approval_gate;
          assert(applied === gate, "PULSE-18: committed gate is present in either response");
          events.push("apply");
          if (throws) throw new Error("synthetic settings update failure");
        },
        () => events.push("warn"),
      );
      assert(result === "synthetic-once", "PULSE-18: enrollment does not fail after commit");
      assert(events.join(",") === (throws ? "show,apply,warn" : "show,apply"),
        "PULSE-18: show recovery before settings update even on failure");
    }
  }
}

committedPulseCodeSurvivesSettingsFailure();
committedPulseDisableClosesProofEvenIfSettingsFail();
console.log("pulse committed settings tests passed");
