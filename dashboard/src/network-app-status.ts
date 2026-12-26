import { harnessDisplayName, normalizeHarnessSlug } from "./approval-center-utils";
import { isConnectableAppHarness } from "./apps/harness-setup-target";
import type { GuardRuntimeSnapshot } from "./guard-types";
import { protectionHealthFor } from "./protection-health";

export function localAppStatus(snapshot: GuardRuntimeSnapshot) {
  const active = new Set(snapshot.managed_installs?.filter(item => item.active)
    .map(item => normalizeHarnessSlug(item.harness)).filter(isConnectableAppHarness));
  const health = new Map(protectionHealthFor(snapshot).apps.map(item => [item.harness, item]));
  function setupStatus(harness: string) {
    if (health.get(harness)?.state !== "protected") return "Check setup";
    const posture = snapshot.harness_postures?.[harness] ?? snapshot.protection_posture;
    const watch = snapshot.harnesses_in_watch?.includes(harness) ?? (posture === "watch");
    return watch ? "Watch · records only" : "Protected";
  }
  return [...active].map(harness => ({ harness, name: harnessDisplayName(harness), status: setupStatus(harness) }));
}
