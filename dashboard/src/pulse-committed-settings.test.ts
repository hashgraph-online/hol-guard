import type { GuardApprovalGatePublicConfig, GuardPulseSettingsPayload } from "./guard-types";
import { presentPulseDisabled } from "./pulse-confirmation";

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

committedPulseDisableClosesProofEvenIfSettingsFail();
console.log("pulse committed settings tests passed");
