import {
  GuardRepairRequestError,
  runGuardRepair,
  type GuardRepairCredentials,
  type GuardRepairReport,
} from "./guard-repair-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import {
  ProtectionRepairFlowError,
  RECHECK_UNAVAILABLE_SIGNATURE,
  type ProtectionRepairResult,
} from "./protection-repair-flow";
import { DeadlineError, withDeadline } from "./use-automatic-retry";
import { fetchResolvedApprovalGate } from "./use-resolved-approval-gate";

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

type RepairLocks = {
  request: (name: string, callback: () => boolean) => Promise<boolean>;
};

function browserLocks(): RepairLocks | null {
  return typeof navigator === "undefined" ? null : navigator.locks ?? null;
}

/**
 * Takes the one automatic repair a problem gets per interval. The browser lock
 * makes checking and recording one step, so two open pages never both get it.
 * A browser that cannot store the claim cannot share it, so there the person
 * starts the repair.
 */
export async function claimAutomaticRepair(
  signature: string,
  storage: RepairStorage | null = browserStorage(),
  locks: RepairLocks | null = browserLocks(),
): Promise<boolean> {
  const claim = () => {
    const now = Date.now();
    if (!automaticRepairDue(signature, now, storage)) return false;
    recordAutomaticRepair(signature, now, storage);
    if (storedStarts(storage)[signature] === now) return true;
    // No repair starts, so the interval is not used up.
    startedInThisPage.delete(signature);
    return false;
  };
  return locks === null ? claim() : locks.request(STORAGE_KEY, claim);
}

/** Guard refused the proof itself, so the person can correct it and try again. */
export function repairProofRejected(error: unknown): error is GuardRepairRequestError {
  return error instanceof GuardRepairRequestError && error.status >= 400 && error.status < 500;
}

/**
 * Whether Guard may repair without being asked. Someone who protects Guard with
 * an approval gate decides when it changes, and the same holds when Guard cannot
 * say whether there is a gate.
 */
export async function automaticRepairAllowed(
  fetchGate: () => Promise<Pick<GuardApprovalGatePublicConfig, "enabled"> | null> = fetchResolvedApprovalGate,
): Promise<boolean> {
  try {
    return (await withDeadline(fetchGate()))?.enabled === false;
  } catch {
    return false;
  }
}

/** Names what a full repair ran but did not finish, or "" when nothing is left. */
export function fullRepairLeftovers(report: GuardRepairReport): string {
  const titles = report.steps
    .filter((step) => step.status === "error" || step.needs_attention.length > 0 || step.budget_exhausted)
    .map((step) => step.title);
  if (titles.length === 0) return "";
  return ` Not finished: ${titles.join(", ")}. Repair Guard in Settings shows why.`;
}

/** Longer than any repair step takes, so a request that never answers still gives the page back. */
export const REPAIR_STEP_LIMIT_MS = 180_000;

/**
 * Repairs protection, and goes on to the full repair when the quick one leaves
 * something behind. With proof the full repair runs first. Without it, a full
 * repair that cannot run never hides what the quick one reported.
 */
export async function repairUntilSettled(input: {
  repairProtection: () => Promise<ProtectionRepairResult>;
  credentials?: GuardRepairCredentials;
  mayRunFullRepair: boolean;
  runFullRepair?: (credentials?: GuardRepairCredentials) => Promise<GuardRepairReport>;
  stepLimitMs?: number;
}): Promise<ProtectionRepairResult> {
  const stepLimitMs = input.stepLimitMs ?? REPAIR_STEP_LIMIT_MS;
  const requestFullRepair = input.runFullRepair
    ?? ((credentials?: GuardRepairCredentials) => runGuardRepair({ credentials }));
  const runFullRepair = (credentials?: GuardRepairCredentials) => withDeadline(requestFullRepair(credentials), stepLimitMs);
  const repairProtection = () => withDeadline(input.repairProtection(), stepLimitMs);
  const recheckAfter = async (report: GuardRepairReport) => {
    const { message, unfinished } = await repairProtection();
    const leftovers = fullRepairLeftovers(report);
    return { message: `${message}${leftovers}`, unfinished: unfinished || leftovers !== "" };
  };
  if (input.credentials !== undefined) {
    return recheckAfter(await runFullRepair(input.credentials));
  }
  let quick: ProtectionRepairResult | null = null;
  let failure: unknown = null;
  try {
    quick = await repairProtection();
  } catch (error: unknown) {
    // It may still be running, and two repairs must not run at once.
    if (error instanceof DeadlineError) throw error;
    failure = error;
  }
  if (quick !== null && (!quick.unfinished || !input.mayRunFullRepair)) return quick;
  const recheckFailed =
    failure instanceof ProtectionRepairFlowError && failure.signature === RECHECK_UNAVAILABLE_SIGNATURE;
  if (quick === null && (!input.mayRunFullRepair || recheckFailed)) throw failure;
  let report: GuardRepairReport;
  try {
    report = await runFullRepair();
  } catch {
    if (quick !== null) return quick;
    throw failure;
  }
  return recheckAfter(report);
}
