import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { HiMiniCheck } from "react-icons/hi2";
import { ActionButton } from "./approval-center-primitives";
import { harnessDisplayName } from "./approval-center-utils";
import { BrandHero } from "./brand-hero";
import { CigarSetupError, cigarSetupReason, isCigarProofError } from "./context-assistance/one-click";
import { requestContextWorkspace } from "./context-assistance/workspaces-api";
import { fetchSettings } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { localName } from "./network-app-checks";
import { quickStart, QuickStop, quickSteps, type QuickRun, type QuickStep } from "./network-quick-run";
import type { AgentNetworkLocalStatus } from "./guard-api";
import { focusNetworkName, NetworkStart } from "./network-start";
import { SettingsSaveProofModal, type SettingsSaveProofCredentials } from "./settings-save-proof-modal";

const ideas = [
  "Should I lease or buy a car?",
  "Plan a week of easy dinners for two",
  "Write a polite email asking for a refund",
];
const link = "min-h-11 font-medium text-blue-700 underline focus-visible:outline-2 focus-visible:outline-brand-blue";
const limit = 4096;
const bytes = (text: string) => new TextEncoder().encode(text).length;

/** Only messages written for this screen are shown. The rest become one plain sentence. */
function reason(cause: unknown) {
  return cause instanceof QuickStop || cause instanceof CigarSetupError || cause instanceof TypeError ? cigarSetupReason(cause, "")
    : "Guard couldn’t finish setting this up. Your question is still here, so you can try again.";
}

const stepText = (apps: string): Record<QuickStep, string> => ({
  cluster: "Make your private Cluster",
  apps: "Add " + apps,
  notes: "Give them shared notes",
  send: "Send your question",
});

function marker(index: number, at: number) {
  if (index < at) return "border-white bg-white text-brand-dark";
  return index === at ? "border-white motion-safe:animate-pulse" : "border-white/40";
}

/** One question, one button. Guard does the setup and opens the conversation. */
export function NetworkQuickStart({ apps, existing, navigate, manage, onStart, onLeave, onDone }: {
  apps: string[];
  /** An empty Cluster to use instead of making one. */
  existing?: { network_id: string; device_enrollment_ref?: string | null };
  navigate: (path: string) => void;
  /** Opens the saved devices and agents, which can outlive a Cluster. */
  manage?: () => void;
  onStart: () => void;
  onLeave: () => void;
  /** Opens that Cluster as an ordinary conversation, or the list when there is none to open. */
  onDone: (network?: string) => void;
}) {
  const names = new Intl.ListFormat("en").format(apps.map(app => localName(app, harnessDisplayName(app))));
  const several = apps.length > 1;
  const [text, setText] = useState("");
  const [step, setStep] = useState<QuickStep | "checking" | null>(null);
  const [error, setError] = useState<{ message: string; open: boolean } | null>(null);
  const [gate, setGate] = useState<GuardApprovalGatePublicConfig | null>(null);
  const [proofError, setProofError] = useState<string | null>(null);
  const run = useRef<QuickRun | null>(null);
  const saved = useRef<QuickRun["draft"]>(undefined);
  const network = existing?.network_id, device = existing?.device_enrollment_ref ?? undefined;
  const field = useRef<HTMLTextAreaElement | null>(null);
  const focusQuestion = useCallback((node: HTMLTextAreaElement | null) => {
    field.current = node;
    if (!network) return focusNetworkName(node);
  }, [network]);
  const live = useRef<AbortController | null>(null);
  const leave = useRef(onLeave);
  useEffect(() => { leave.current = onLeave; });
  useEffect(() => () => {
    live.current?.abort();
    // The screen can be hidden and shown again, so it must not come back mid-step.
    setStep(null);
    setGate(null);
    leave.current();
  }, []);
  useEffect(() => {
    if (!network || !device) return;
    const controller = new AbortController();
    // A setup that stopped halfway left its question in the Cluster.
    void requestContextWorkspace("workspace-access", { action: "cluster_draft", network_id: network, device_ref: device }, undefined, controller.signal)
      .then(({ revision, message, unconfirmed }) => {
        if (typeof message !== "string" || typeof revision !== "string") return;
        // A saved question that was never shown here must not be replaced unseen.
        // While setup runs the box is gone, but its question still counts.
        if (message && (run.current || field.current?.value)) return;
        if (unconfirmed !== true) saved.current = { revision, message };
        if (message) setText(message);
      }).catch(() => {});
    return () => controller.abort();
  }, [network, device]);

  const message = text.trim();
  const tooLong = bytes(message) > limit;

  function stop(cause: unknown) {
    const open = cause instanceof QuickStop && cause.open;
    setError({ open, message: reason(cause) });
    setStep(null);
  }

  async function go(proof?: SettingsSaveProofCredentials) {
    const controller = live.current = new AbortController();
    const { signal } = controller;
    setGate(null);
    setProofError(null);
    setStep("cluster");
    try {
      const id = await quickStart(run.current!, proof, signal, next => { if (!signal.aborted) setStep(next); });
      if (!signal.aborted) onDone(id);
    } catch (cause) {
      if (signal.aborted) return;
      if (!isCigarProofError(cause)) return stop(cause);
      // What is already done stays done. Only the approval is asked for again.
      try {
        const config = (await fetchSettings({ signal })).settings.approval_gate;
        if (!config?.enabled) return stop(cause);
        setProofError(proof ? cigarSetupReason(cause, "That didn’t match. Try again.") : null);
        setGate(config);
        setStep(null);
      } catch (failed) { if (!signal.aborted) stop(failed); }
    }
  }

  async function start(event: FormEvent) {
    event.preventDefault();
    if (step) return;
    if (!message || tooLong) return field.current?.focus();
    setError(null);
    setStep("checking");
    const last = run.current;
    run.current = last ? { ...last, message } : { message, apps, joined: [], network, device, draft: saved.current };
    onStart();
    const controller = live.current = new AbortController();
    try {
      const config = (await fetchSettings({ signal: controller.signal })).settings.approval_gate;
      if (controller.signal.aborted) return;
      if (!config?.enabled) return void go();
      setGate(config);
      setStep(null);
    } catch (cause) { if (!controller.signal.aborted) stop(cause); }
  }

  const working = step !== null && step !== "checking";
  const labels = stepText(names);
  const at = working ? quickSteps.indexOf(step) : -1;
  const made = run.current?.network;
  const idle = error ? "Try again" : "Start";
  const does = `${existing ? "Adds" : "Makes a private Cluster on this computer, adds"} ${names} and turns on the notes ${several ? "they share" : "it keeps"}. The notes live in a folder called Guard Cluster in your home folder.`;

  return <>
    <BrandHero tone={working ? "clear" : "setup"} liveLabel={working ? "Connecting" : names + " found"} compact markOnSmall="inline" labelledBy="quick-start">
      {working ? <>
        <h2 id="quick-start" ref={focusNetworkName} tabIndex={-1} className="guard-hero-title pr-12 text-3xl font-semibold tracking-tight outline-none sm:text-4xl lg:pr-0">Getting your {several ? "agents" : "agent"} together</h2>
        <p className="line-clamp-3 max-w-2xl text-base leading-7 text-white/85 [overflow-wrap:anywhere]">“{message}”</p>
        <ol className="max-w-md space-y-1">
          {quickSteps.map((id, index) => <li key={id} aria-current={index === at ? "step" : undefined}
            className={"flex min-h-11 items-center gap-3 text-base transition-opacity duration-300 " + (index > at ? "opacity-70" : "")}>
            <span aria-hidden="true" className={"grid size-6 shrink-0 place-items-center rounded-full border " +
              marker(index, at)}>
              {index < at ? <HiMiniCheck className="size-4" /> : index === at && <span className="size-2 rounded-full bg-white" />}
            </span>
            <span>{labels[id]}{index < at && <span className="sr-only">, done</span>}</span>
          </li>)}
        </ol>
        <p role="status" className="text-sm text-white/80"><span className="sr-only">{labels[step]}. </span>
          {step === "notes" ? "The first time can take a minute. Keep this window open." : "Keep this window open."}</p>
      </> : <form onSubmit={event => void start(event)} className="space-y-5">
        <div className="space-y-3">
          <h2 id="quick-start" className="guard-hero-title max-w-xl pr-12 text-3xl font-semibold tracking-tight sm:text-4xl lg:pr-0">
            {several ? "Ask once. Your AI apps answer together." : "Ask a question. Get an answer right here."}
          </h2>
          <p className="max-w-xl text-base leading-7 text-white/85">{names} {several ? "are" : "is"} on this computer. Type what you need and Guard sets up the rest.</p>
        </div>
        <div>
          <label htmlFor="quick-question" className="mb-2 block text-sm font-semibold">What do you need help with?</label>
          <textarea id="quick-question" ref={focusQuestion} rows={3} value={text} readOnly={step !== null}
            aria-invalid={tooLong || undefined} aria-describedby={tooLong ? "quick-long" : undefined}
            onChange={event => setText(event.target.value)}
            onKeyDown={event => { if (event.key === "Enter" && (event.metaKey || event.ctrlKey)) event.currentTarget.form?.requestSubmit(); }}
            className="block w-full max-w-2xl resize-y rounded-lg border border-white/40 bg-white p-3 text-base leading-7 text-brand-dark focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white" />
          {tooLong && <p id="quick-long" role="alert" className="mt-2 text-sm">That’s too long to send at once. Shorten it a little.</p>}
          {!text && <div role="group" aria-label="Ideas to try" className="mt-3 flex max-w-2xl flex-wrap gap-2">
            {ideas.map(idea => <button key={idea} type="button" onClick={() => { setText(idea); field.current?.focus(); }}
              className="min-h-11 rounded-lg border border-white/30 px-3 py-2 text-left text-sm text-white/90 transition-colors duration-150 hover:bg-white/10 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white">{idea}</button>)}
          </div>}
        </div>
        {error && <p role="alert" className="max-w-2xl rounded-lg bg-white p-3 text-sm leading-6 text-brand-dark">{error.message}</p>}
        <div className="guard-hero-ctas flex flex-wrap gap-3">
          <ActionButton type="submit" data-primary="true" disabled={step !== null}>{step ? "Checking…" : idle}</ActionButton>
          {error && (made || error.open) ? <ActionButton variant="outline" onClick={() => onDone(made)}>{made ? "Open your Cluster" : "See your Clusters"}</ActionButton>
            : !existing && <ActionButton variant="outline" onClick={() => navigate("/clusters/join")}>Join a Cluster</ActionButton>}
        </div>
        <p className="max-w-2xl text-sm leading-6 text-white/80">
          {several ? "Each app sends your question to its own AI service." : names + " sends your question to its own AI service."} {several ? "They" : "It"} can’t open your files from here. Nobody else sees the conversation unless you invite them.
        </p>
      </form>}
    </BrandHero>
    {!working && <div className="text-sm leading-6 text-slate-600">
      <p className="max-w-3xl"><span className="font-semibold text-brand-dark">What Start does.</span> {does}</p>
      {network && <button type="button" onClick={() => onDone(network)} className={link}>Choose agents yourself</button>}
      {!existing && <div className="flex flex-wrap gap-x-6">
        <button type="button" onClick={() => navigate("/clusters/new")} className={link}>Set it up step by step instead</button>
        {manage && <button type="button" onClick={manage} className={link}>Devices and agents</button>}
      </div>}
    </div>}
    <SettingsSaveProofModal open={gate !== null} mode="verify-save" gate={gate} title={several ? "Start your agents" : "Start your agent"} confirmLabel="Start"
      detail={does + " Then it sends your question."} error={proofError} pending={false}
      onCancel={() => { setGate(null); setProofError(null); }} onConfirm={credentials => void go(credentials)} />
  </>;
}

/** What someone sees before they have any Cluster. */
export function FirstCluster({ status, navigate, refresh, manage, ...run }: {
  status: AgentNetworkLocalStatus | null; navigate: (path: string) => void; refresh: () => void; manage: () => void;
  onStart: () => void; onLeave: () => void; onDone: (network?: string) => void;
}) {
  const apps = status?.startable_apps;
  return apps?.length && status?.enrollment_auth === "cloud_dpop_v1"
    ? <NetworkQuickStart apps={apps} navigate={navigate} manage={manage} {...run} />
    : <NetworkStart navigate={navigate} installable={!!apps && !apps.length} refresh={refresh} />;
}
