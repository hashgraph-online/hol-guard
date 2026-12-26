import type { GuardContextAssistanceConfig } from "../guard-types";
import { ContextAssistanceApiError } from "./api";
import { contextStatusCopy } from "./status";
import type { ContextAssistanceStatus } from "./types";
import { canCommitCigarJob, cigarJobPending, cigarVersionJobId } from "./versions-actions";
import type { CigarVersionsReply, CigarVersionsRequest } from "./versions-api";
import type { CigarVersionsData } from "./versions-data";
import { parseCigarVersionJob, type CigarVersionJob } from "./versions-jobs";
import type { ContextProof } from "./workspaces-api";
import { canStartCigar, type CigarTab } from "./workspace-model";

export type CigarSetupStage = "check" | "start";
export const CIGAR_SETUP_STAGE_LABELS: Record<CigarSetupStage, string> = {
  check: "Making sure it is safe",
  start: "Starting up",
};
/** `wait` marks a block that clears by itself, so the page re-checks instead of waiting for a click. */
export type CigarSetupBlock = { title: string; detail: string; tab?: CigarTab; wait?: boolean };
export type CigarSetupRun = {
  kind: "run";
  runtime_id: string | null;
  stages: CigarSetupStage[];
  /** False only when the saved preference already permits a start, which needs no proof. */
  approval: boolean;
  /** A safety check this tab already prepared; setup commits it instead of starting another. */
  commit?: { job_id: string; expected_generation: string; reconnect: boolean };
};
export type CigarSetupPlan = { kind: "ready" } | { kind: "blocked"; block: CigarSetupBlock } | CigarSetupRun;

const blocked = (title: string, detail: string, tab?: CigarTab, wait?: boolean): CigarSetupPlan => ({ kind: "blocked", block: { title, detail, tab, wait } });

/**
 * Choose the shortest path from native metadata. CIGAR runs on the engine built
 * into Guard, so setup never downloads anything or needs Python.
 */
export function planCigarSetup(data: CigarVersionsData, options: { locked: boolean; dirty: boolean; adopt?: string | null }): CigarSetupPlan {
  const { state } = data;
  if (state.effective_enabled) return { kind: "ready" };
  if (options.dirty) return blocked("Save your changes first", "You have unsaved settings on this page. Save or undo them, then turn CIGAR on.");
  // Committing a held job needs the same clearance as any commit; a lock leaves it to the checks below.
  const adopted = options.adopt && !cigarSetupHold(state, options)
    ? planCigarAdopt(data.jobs.find((job) => job.job_id === options.adopt), state)
    : null;
  if (adopted) return adopted;
  const busy = cigarBusyHold(state, data.jobs);
  if (busy) return busy;
  if (options.locked || (state.restriction && !state.effective_preferences.enabled)) {
    // A managed computer can still start the selection its administrator already turned on.
    return planCigarStart(state, false) ?? blocked("Your organization manages CIGAR", "An administrator controls CIGAR on this computer. Ask them if you need it turned on.");
  }
  const selected = state.preferences.runtime_id;
  const installed = data.installations;
  const current = selected && installed.some((item) => item.runtime_id === selected) ? selected : null;
  const reusable = current ?? installed.find((item) => item.builtin === true)?.runtime_id ?? null;
  if (!reusable) {
    return blocked("Update Guard to use CIGAR", "This copy of Guard does not include the CIGAR engine. Update Guard, then turn CIGAR on.");
  }
  const tail: CigarSetupStage[] = reusable === current ? ["start"] : ["check", "start"];
  return { kind: "run", runtime_id: reusable, stages: tail, approval: tail.length > 1 || !state.preferences.enabled };
}

/** A safety check this tab prepared that Guard still holds open: finish it rather than wait for it to expire. */
export function planCigarAdopt(job: CigarVersionJob | undefined, state: ContextAssistanceStatus): CigarSetupRun | null {
  if (state.effective_enabled || state.job || job?.family !== "selection" || !canCommitCigarJob(job, state)) return null;
  return { kind: "run", runtime_id: job.target_runtime_id, stages: ["check", "start"], approval: true,
    commit: { job_id: job.job_id, expected_generation: job.expected_generation, reconnect: job.reconnect_required } };
}

/** A running or paused task owns the selection, so nothing else may start until it settles. */
export function cigarBusyHold(state: ContextAssistanceStatus, jobs: CigarVersionJob[]): CigarSetupPlan | null {
  if (state.job || jobs.some(cigarJobPending)) return blocked("CIGAR is busy", "Another CIGAR task is still finishing. This button comes back when it is done.", "versions", true);
  if (jobs.some((job) => job.phase === "recovery_required")) {
    return blocked("An earlier setup did not finish", "Guard paused an earlier CIGAR task so nothing breaks. Open Updates to finish or undo it.", "versions");
  }
  return null;
}

/** Unsaved settings and an administrator's lock stop every path, including finishing a prepared check. */
export function cigarSetupHold(state: ContextAssistanceStatus, options: { locked: boolean; dirty: boolean }): CigarSetupPlan | null {
  if (state.effective_enabled) return null;
  if (options.dirty) return blocked("Save your changes first", "You have unsaved settings on this page. Save or undo them, then turn CIGAR on.");
  if (options.locked || (state.restriction && !state.effective_preferences.enabled)) {
    return blocked("Your organization manages CIGAR", "An administrator controls CIGAR on this computer. Ask them if you need it turned on.");
  }
  return null;
}

/** A saved, selected preference can start without version metadata (for example on an older daemon). */
// Without the version list: a lock or unsaved change stops adopting a held job, but a managed
// computer can still start the selection its administrator already turned on.
export function planCigarHeldJob(job: CigarVersionJob | undefined, state: ContextAssistanceStatus,
  status: ContextAssistanceStatus | null, options: { locked: boolean; dirty: boolean }): CigarSetupPlan | null {
  if (state.effective_enabled) return null;
  if (options.dirty) return cigarSetupHold(state, options);
  const busy = cigarBusyHold(state, job ? [job] : []);
  if (busy) return busy;
  const hold = cigarSetupHold(state, options);
  if (!hold) return planCigarAdopt(job, state);
  return planCigarStart(status, options.dirty) ? null : hold;
}

export function planCigarStart(status: ContextAssistanceStatus | null, dirty: boolean): CigarSetupRun | null {
  return status && canStartCigar(status, dirty) ? { kind: "run", runtime_id: status.preferences.runtime_id,
    stages: ["start"], approval: false } : null;
}

export class CigarSetupError extends Error {
  constructor(public readonly stage: CigarSetupStage | null, message: string, public readonly needsProof = false) {
    super(message);
    this.name = "CigarSetupError";
  }
}
export class CigarSetupStopped extends Error {
  constructor() { super("CIGAR setup stopped."); this.name = "CigarSetupStopped"; }
}

export type CigarSetupDeps = {
  versions: (input: CigarVersionsRequest, proof?: ContextProof) => Promise<CigarVersionsReply>;
  saveSettings: (config: GuardContextAssistanceConfig, proof?: ContextProof) => Promise<GuardContextAssistanceConfig>;
  activate: () => Promise<ContextAssistanceStatus>;
  status: () => Promise<ContextAssistanceStatus>;
  sleep: (ms: number) => Promise<void>;
  now: () => number;
  stopped: () => boolean;
  onStage: (stage: CigarSetupStage) => void;
  /** The job a Stop should cancel, or null between jobs. */
  onJob: (jobId: string | null) => void;
  onState: (state: ContextAssistanceStatus) => void;
  onSaved: (config: GuardContextAssistanceConfig, previous: GuardContextAssistanceConfig) => void;
};

// A busy computer can leave Guard unable to answer for a while; the job keeps running meanwhile.
const JOB_LIMIT_MS = 180_000, START_LIMIT_MS = 120_000, POLL_MS = 800, QUIET_LIMIT_MS = 30_000;
const failedPhases = new Set(["failed", "cancelled", "recovery_required"]);
export const isCigarProofError = (cause: unknown) => cause instanceof ContextAssistanceApiError
  && (cause.code.startsWith("approval_gate") || cause.code === "approval_required");
const transient = (cause: unknown) => !(cause instanceof ContextAssistanceApiError)
  || cause.code.endsWith("context_stale") || cause.code.endsWith("outcome_unknown") || cause.code === "context_assistance_unavailable";
const missingJob = (cause: unknown) => cause instanceof ContextAssistanceApiError && cause.code.endsWith("job_missing");

// The browser's own wording for a dropped or timed-out request ("Failed to fetch", "signal timed out") means nothing to people.
const NO_ANSWER = "Guard did not answer. It may still be starting or busy. Try again in a minute.";
export function cigarSetupReason(cause: unknown, fallback: string): string {
  if (cause instanceof TypeError || cause instanceof DOMException) return NO_ANSWER;
  return cause instanceof Error ? cause.message : fallback;
}

function guard(deps: Pick<CigarSetupDeps, "stopped">) {
  if (deps.stopped()) throw new CigarSetupStopped();
}
function failure(stage: CigarSetupStage, cause: unknown): never {
  if (cause instanceof CigarSetupStopped || cause instanceof CigarSetupError) throw cause;
  if (isCigarProofError(cause)) throw new CigarSetupError(stage, "Guard needs your approval password to continue.", true);
  throw new CigarSetupError(stage, cigarSetupReason(cause, "Guard did not confirm this step."));
}

function failedJobCopy(code: string): string {
  if (code.endsWith("deadline_exceeded")) {
    return "This computer took too long to finish this step, so Guard stopped it. Nothing was turned on. Try again when the computer is less busy.";
  }
  if (code.endsWith("inputs_invalid")) {
    return "Guard could not start this step with its current settings. Nothing was turned on. Update Guard, then try again.";
  }
  // The code stays in Updates > Job details for support; people get what happened and what to do.
  return "Guard could not finish this step. Nothing was turned on. Try again, or open Updates to see what happened.";
}

/** Submit once, then follow the job by id. An unknown submit outcome is observed, never resent. */
async function follow(
  deps: CigarSetupDeps, stage: CigarSetupStage, input: CigarVersionsRequest & { job_id: string }, proof: ContextProof | undefined,
  done: (job: CigarVersionJob, state: ContextAssistanceStatus) => boolean,
): Promise<{ job: CigarVersionJob; state: ContextAssistanceStatus }> {
  guard(deps);
  deps.onJob(input.job_id);
  // After an unknown submit outcome Guard may register the job late, so a missing job is not yet an answer.
  let uncertain = false;
  let limit = JOB_LIMIT_MS;
  try {
    deps.onState((await deps.versions(input, proof)).state);
  } catch (cause) {
    if (!transient(cause)) failure(stage, cause);
    uncertain = true;
  }
  const started = deps.now();
  // Silence counts from Guard's last answer, so a slow failing poll cannot stretch it.
  let heard = started;
  for (;;) {
    guard(deps);
    let reply: CigarVersionsReply | null = null;
    try {
      reply = await deps.versions({ action: "job", job_id: input.job_id });
      heard = deps.now();
      uncertain = false;
    } catch (cause) {
      const retry = transient(cause) || (uncertain && missingJob(cause));
      if (!retry) failure(stage, cause);
      if (deps.now() - heard > QUIET_LIMIT_MS) {
        throw new CigarSetupError(stage, "Guard did not confirm this step. Check Updates before trying again.");
      }
    }
    if (reply) {
      deps.onState(reply.state);
      const job = parseCigarVersionJob(reply.result);
      // Some steps get a longer window than others; wait as long as Guard does.
      limit = Math.max(limit, job.deadline_at_ms - job.created_at_ms + 60_000);
      if (done(job, reply.state)) { deps.onJob(null); return { job, state: reply.state }; }
      if (failedPhases.has(job.phase)) {
        throw new CigarSetupError(stage, job.phase === "recovery_required"
          ? "Guard paused this step so nothing breaks. Open Updates to finish or undo it."
          : failedJobCopy(job.code));
      }
    }
    if (deps.now() - started > limit) throw new CigarSetupError(stage, "This is taking longer than expected. Guard is still working; check Updates in a minute.");
    await deps.sleep(POLL_MS);
  }
}

/** Run the plan to a verified Ready state. Stop wins at every boundary. */
/** Turning on also lets CIGAR add matching project files to each prompt unless someone already chose otherwise. */
export function turnOnPreferences(previous: GuardContextAssistanceConfig, runtime: string): GuardContextAssistanceConfig {
  const untouched = !previous.sources.workspace_documents && !previous.sources.source_set_id;
  if (!untouched) return { ...previous, enabled: true, runtime_id: runtime };
  return { ...previous, enabled: true, runtime_id: runtime,
    sources: { ...previous.sources, workspace_documents: true, source_set_id: "selected-workspaces" },
    features: { ...previous.features, agent_context: true } };
}

export async function runCigarSetup(plan: CigarSetupRun, initial: ContextAssistanceStatus, deps: CigarSetupDeps, proof?: ContextProof): Promise<ContextAssistanceStatus> {
  let state = initial;
  const runtime = plan.runtime_id;
  if (!runtime) throw new CigarSetupError("check", "Guard did not report the CIGAR engine.");
  if (plan.commit) {
    deps.onStage("check");
    const committed = await follow(deps, "check", { action: "commit", ...plan.commit }, proof, (item) => item.phase === "completed");
    state = committed.state;
  } else if (state.preferences.runtime_id !== runtime) {
    deps.onStage("check");
    const id = cigarVersionJobId();
    const ready = await follow(deps, "check",
      { action: "prepare_switch", job_id: id, target_runtime_id: runtime, expected_generation: state.generation }, proof,
      (item, current) => item.family === "selection" && canCommitCigarJob(item, current));
    const job = ready.job;
    if (job.family !== "selection") throw new CigarSetupError("check", "Guard returned an unexpected job.");
    const committed = await follow(deps, "check",
      { action: "commit", job_id: id, expected_generation: job.expected_generation, reconnect: job.reconnect_required }, proof,
      (item) => item.phase === "completed");
    state = committed.state;
  }
  guard(deps);
  deps.onStage("start");
  if (!state.preferences.enabled || state.preferences.runtime_id !== runtime) {
    const previous = state.preferences;
    let saved: GuardContextAssistanceConfig;
    try {
      saved = await deps.saveSettings(turnOnPreferences(previous, runtime), proof);
    } catch (cause) { failure("start", cause); }
    deps.onSaved(saved, previous);
  }
  return activateAndVerifyCigar(deps);
}

export async function activateAndVerifyCigar(deps: Pick<CigarSetupDeps, "stopped" | "activate" | "status" | "onState" | "now" | "sleep">) {
  guard(deps);
  let state: ContextAssistanceStatus | undefined;
  // A lost activate reply is followed through live status; only a check that never appears allows another try.
  let fresh = true, unconfirmed = false;
  try { state = await deps.activate(); } catch (cause) { if (!transient(cause)) failure("start", cause); fresh = false; unconfirmed = true; }
  if (state) deps.onState(state);
  const started = deps.now();
  let sawJob = !!state?.job;
  for (;;) {
    if (fresh && state?.effective_enabled) return state;
    guard(deps);
    if (fresh && state && !state.requested_enabled) {
      if (unconfirmed) throw new CigarSetupError("start", "Guard did not get the request to start CIGAR. Try again.");
      throw new CigarSetupStopped();
    }
    if (fresh && state && state.job === null && (sawJob || deps.now() - started > 3_000)) throw new CigarSetupError("start", contextStatusCopy(state).detail);
    if (deps.now() - started > START_LIMIT_MS) {
      throw new CigarSetupError("start", "CIGAR is taking longer than expected to start. Refresh status in a minute.");
    }
    await deps.sleep(POLL_MS);
    try { state = await deps.status(); fresh = true; } catch (cause) { if (!transient(cause)) failure("start", cause); fresh = false; continue; }
    // Once Guard shows the request, a later off state is a real stop, not a lost request.
    if (state.requested_enabled) unconfirmed = false;
    sawJob ||= state.job !== null;
    deps.onState(state);
  }
}
