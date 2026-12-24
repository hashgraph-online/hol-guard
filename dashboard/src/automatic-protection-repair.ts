import { GuardRepairRequestError, runGuardRepair, type GuardRepairCredentials } from "./guard-repair-api";
import { ProtectionRepairFlowError, RECHECK_UNAVAILABLE_SIGNATURE } from "./protection-repair-flow";

/** How long a problem must stay the same before Guard repairs it, so a normal restart settles first. */
export const AUTOMATIC_REPAIR_DELAY_MS = 2000;

/** The same problem is repaired automatically at most this often, across every open page. */
export const AUTOMATIC_REPAIR_INTERVAL_MS = 10 * 60_000;

const STORAGE_KEY = "hol-guard.automatic-repair";

type RepairStorage = Pick<Storage, "getItem" | "setItem">;

const startedInThisPage = new Map<string, number>();

function browserStorage(): RepairStorage | null {
  try {
    return typeof window === "undefined" ? null : window.localStorage;
  } catch {
    return null;
  }
}

function storedStarts(storage: RepairStorage | null): Record<string, number> {
  try {
    const parsed: unknown = JSON.parse(storage?.getItem(STORAGE_KEY) ?? "{}");
    if (typeof parsed !== "object" || parsed === null) return {};
    return Object.fromEntries(
      Object.entries(parsed).filter((entry): entry is [string, number] => typeof entry[1] === "number"),
    );
  } catch {
    return {};
  }
}

function startedRecently(startedAt: number | undefined, now: number): boolean {
  return startedAt !== undefined && Math.abs(now - startedAt) < AUTOMATIC_REPAIR_INTERVAL_MS;
}

export function automaticRepairDue(
  signature: string,
  now = Date.now(),
  storage: RepairStorage | null = browserStorage(),
): boolean {
  if (signature === "") return false;
  return !startedRecently(startedInThisPage.get(signature), now)
    && !startedRecently(storedStarts(storage)[signature], now);
}

export function recordAutomaticRepair(
  signature: string,
  now = Date.now(),
  storage: RepairStorage | null = browserStorage(),
): void {
  startedInThisPage.set(signature, now);
  try {
    const recent = Object.entries(storedStarts(storage)).filter(([, startedAt]) => startedRecently(startedAt, now));
    storage?.setItem(STORAGE_KEY, JSON.stringify({ ...Object.fromEntries(recent), [signature]: now }));
  } catch {
    // This page still remembers the start in memory.
  }
}

/** Guard refused the proof itself, so the person can correct it and try again. */
export function repairProofRejected(error: unknown): error is GuardRepairRequestError {
  return error instanceof GuardRepairRequestError && error.status >= 400 && error.status < 500;
}

/**
 * Repairs protection, and goes on to the full repair when the quick one leaves
 * something behind. With proof the full repair runs first. Without it, a full
 * repair that cannot run never hides what the quick one reported.
 */
export async function repairUntilSettled(input: {
  repairProtection: () => Promise<string>;
  credentials?: GuardRepairCredentials;
  mayRunFullRepair: boolean;
  runFullRepair?: (credentials?: GuardRepairCredentials) => Promise<unknown>;
}): Promise<string> {
  const runFullRepair = input.runFullRepair
    ?? ((credentials?: GuardRepairCredentials) => runGuardRepair({ credentials }));
  if (input.credentials !== undefined) {
    await runFullRepair(input.credentials);
    return input.repairProtection();
  }
  try {
    return await input.repairProtection();
  } catch (error: unknown) {
    const recheckFailed =
      error instanceof ProtectionRepairFlowError && error.signature === RECHECK_UNAVAILABLE_SIGNATURE;
    if (!input.mayRunFullRepair || recheckFailed) throw error;
    try {
      await runFullRepair();
    } catch {
      throw error;
    }
    return input.repairProtection();
  }
}
