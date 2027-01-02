import { useEffect, useRef, useState, type FormEvent } from "react";
import { HiMiniCheck } from "react-icons/hi2";
import { ActionButton } from "./approval-center-primitives";
import { harnessDisplayName } from "./approval-center-utils";
import { BrandHero } from "./brand-hero";
import { CigarSetupError, cigarSetupReason, isCigarProofError } from "./context-assistance/one-click";
import { fetchSettings, type AgentNetworkLocalStatus } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { localName, type LocalApps } from "./network-app-checks";
import { useAppAsk } from "./network-app-asking";
import { connectApps, QuickStop, quickSteps, settable, type QuickResult, type QuickRun, type QuickStep } from "./network-quick-run";
import { focusNetworkName, NetworkStart } from "./network-start";
import { SettingsSaveProofModal, type SettingsSaveProofCredentials } from "./settings-save-proof-modal";

const link = "min-h-11 font-medium text-blue-700 underline focus-visible:outline-2 focus-visible:outline-brand-blue";

export const appName = (app: string) => localName(app, harnessDisplayName(app));
export const appList = (apps: string[], type: "conjunction" | "disjunction" = "conjunction") =>
  new Intl.ListFormat("en", { type }).format(apps.map(appName));

/** Only messages written for this screen are shown. The rest become one plain sentence. */
function reason(cause: unknown) {
  return cause instanceof QuickStop || cause instanceof CigarSetupError || cause instanceof TypeError ? cigarSetupReason(cause, "")
    : "Guard couldn’t finish connecting your apps. What’s done is saved, so you can try again.";
}

const stepText: Record<QuickStep, string> = {
  cluster: "Make your private Cluster",
  apps: "Bring in your apps",
  notes: "Give them a shared notebook",
  settings: "Add Guard to each app",
  ask: "Let them ask each other",
};

function marker(index: number, at: number) {
  if (index < at) return "border-white bg-white text-brand-dark";
  return index === at ? "border-white motion-safe:animate-pulse" : "border-white/40";
}

/** The Cluster works, but not every app ended up the way it was asked for. */
function Finished({ missed, quiet, chosen, open }: QuickResult & { chosen: string[]; open: () => void }) {
  const many = missed.length > 1;
  const title = missed.length ? `${appList(missed)} ${many ? "need" : "needs"} a hand.` : `${appList(quiet)} won’t answer yet.`;
  return <BrandHero tone="setup" liveLabel="Almost done" compact markOnSmall="inline" labelledBy="connect-apps">
    <h2 id="connect-apps" ref={focusNetworkName} tabIndex={-1} className="guard-hero-title max-w-xl pr-12 text-3xl font-semibold tracking-tight outline-none sm:text-4xl lg:pr-0">Your Cluster is ready. {title}</h2>
    {!!missed.length && <p className="max-w-xl text-base leading-7 text-white/85">Guard couldn’t confirm that it’s in {many ? "their" : "its"} settings. You can check or add it yourself under Agents.{missed.length < chosen.length && " Everything else can ask."}</p>}
    {!!quiet.length && <p className="max-w-xl text-base leading-7 text-white/85">Your other projects already use every place for answering apps, so {appList(quiet)} can only ask for now. Free a place under Context, then connect your apps again.</p>}
    <div className="guard-hero-ctas flex flex-wrap gap-3"><ActionButton data-primary="true" onClick={open}>Open your Cluster</ActionButton></div>
  </BrandHero>;
}

/** What the live badge says while choosing or connecting. */
function badge(working: boolean, count: number) {
  if (working) return "Connecting";
  return count === 1 ? "1 app found" : `${count} apps found`;
}

/** What pressing the button will change, said before it is pressed. */
function changes(chosen: string[], answering: string[], existing: boolean, moving: boolean) {
  const start = existing ? "Guard" : "Guard makes a private Cluster on this computer,";
  const move = moving ? " Your apps ask another Cluster now. This switches them to this one." : "";
  return `${start} adds itself to the settings of ${appList(chosen)} and backs up each settings file first. ` +
    `Those apps can then ask questions, and ${appList(answering)} can answer.${move} Shared notes live in a folder called Guard Cluster in your home folder.`;
}

/** Pick the apps you already use, press once, and they can ask each other. */
export function NetworkConnectApps({ helpers, found, used, existing, navigate, manage, onStart, onLeave, onDone }: {
  /** Apps Guard can start, so these can answer. */
  helpers: string[];
  found?: LocalApps;
  /** Apps with settings on this computer, including ones Guard doesn’t protect. */
  used?: string[];
  /** A Cluster to use instead of making one. */
  existing?: { network_id: string; device_enrollment_ref?: string | null };
  navigate: (path: string) => void;
  /** Opens the saved devices and agents, which can outlive a Cluster. */
  manage?: () => void;
  onStart: () => void;
  onLeave: () => void;
  /** Opens that Cluster, or the list when there is none to open. */
  onDone: (network?: string) => void;
}) {
  const here = settable.filter(app => helpers.includes(app) || used?.includes(app) || found?.some(item => item.harness === app));
  const [skipped, setSkipped] = useState<string[]>([]);
  const chosen = here.filter(app => !skipped.includes(app));
  const answering = chosen.filter(app => helpers.includes(app));
  const [step, setStep] = useState<QuickStep | "checking" | null>(null);
  const [error, setError] = useState<{ message: string; open: boolean } | null>(null);
  const [rest, setRest] = useState<QuickResult | null>(null);
  const [gate, setGate] = useState<GuardApprovalGatePublicConfig | null>(null);
  const [proofError, setProofError] = useState<string | null>(null);
  const run = useRef<QuickRun | null>(null);
  const network = existing?.network_id, device = existing?.device_enrollment_ref ?? undefined;
  const { asks } = useAppAsk(network, device);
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
      const done = await connectApps(run.current!, proof, signal, next => { if (!signal.aborted) setStep(next); });
      if (signal.aborted) return;
      if (!done.missed.length && !done.quiet.length) return onDone(done.network);
      setRest(done);
      setStep(null);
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
    if (step || !answering.length) return;
    setError(null);
    setStep("checking");
    const last = run.current;
    // Settings and the typed approval can change between tries, so each one confirms them again.
    run.current = { joined: [], network, device, ...last, ready: [], approved: false, apps: chosen, helpers: answering };
    run.current.joined = run.current.joined.filter(app => chosen.includes(app));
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
  const at = working ? quickSteps.indexOf(step) : -1;
  const made = run.current?.network;
  const idle = error ? "Try again" : "Connect my apps";
  const press = step ? "Checking…" : idle;
  const title = here.length > 1 ? "Your AI apps can work together now." : "Get a second opinion from your AI.";
  const canOpen = !!error && (!!made || error.open);
  const names = appList(chosen);
  const does = changes(chosen, answering, !!existing, asks?.state === "another_cluster");

  if (rest) return <Finished {...rest} chosen={chosen} open={() => onDone(rest.network)} />;

  return <>
    <BrandHero tone={working ? "clear" : "setup"} liveLabel={badge(working, here.length)} compact markOnSmall="inline" labelledBy="connect-apps">
      {working ? <>
        <h2 id="connect-apps" ref={focusNetworkName} tabIndex={-1} className="guard-hero-title pr-12 text-3xl font-semibold tracking-tight outline-none sm:text-4xl lg:pr-0">Introducing your apps to each other</h2>
        <p className="max-w-2xl text-base leading-7 text-white/85">{names}</p>
        <ol className="max-w-md space-y-1">
          {quickSteps.map((id, index) => <li key={id} aria-current={index === at ? "step" : undefined}
            className={"flex min-h-11 items-center gap-3 text-base transition-opacity duration-300 " + (index > at ? "opacity-70" : "")}>
            <span aria-hidden="true" className={"grid size-6 shrink-0 place-items-center rounded-full border " + marker(index, at)}>
              {index < at ? <HiMiniCheck className="size-4" /> : index === at && <span className="size-2 rounded-full bg-white" />}
            </span>
            <span>{stepText[id]}{index < at && <span className="sr-only">, done</span>}</span>
          </li>)}
        </ol>
        <p role="status" className="text-sm text-white/80"><span className="sr-only">{stepText[step]}. </span>
          {step === "notes" ? "The first time can take a minute. Keep this window open." : "Keep this window open."}</p>
      </> : <form onSubmit={event => void start(event)} className="space-y-5">
        <div className="space-y-3">
          <h2 id="connect-apps" ref={existing ? undefined : focusNetworkName} tabIndex={-1} className="guard-hero-title max-w-xl pr-12 text-3xl font-semibold tracking-tight outline-none sm:text-4xl lg:pr-0">
            {title}
          </h2>
          <p className="max-w-xl text-base leading-7 text-white/85">Keep using the apps you have. Ask in any of them, and your Cluster brings the answers back to you there.</p>
        </div>
        <fieldset disabled={step !== null} className="max-w-xl">
          <legend className="mb-2 text-sm font-semibold">Apps to connect</legend>
          <div className="divide-y divide-white/15 border-y border-white/15">
            {here.map(app => <label key={app} className="flex min-h-12 cursor-pointer items-center gap-3 py-2">
              <input type="checkbox" checked={!skipped.includes(app)} className="size-5 shrink-0 accent-brand-blue focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white"
                onChange={event => setSkipped(event.target.checked ? skipped.filter(id => id !== app) : [...skipped, app])} />
              <span className="flex-1 font-medium">{appName(app)}</span>
              <span className="text-sm text-white/75">{helpers.includes(app) ? "Asks and answers" : "Asks"}</span>
            </label>)}
          </div>
          {!answering.length && <p role="status" className="mt-2 text-sm">Keep {appList(helpers, "disjunction")} so someone can answer.</p>}
        </fieldset>
        {error && <p role="alert" className="max-w-2xl rounded-lg bg-white p-3 text-sm leading-6 text-brand-dark">{error.message}</p>}
        <div className="guard-hero-ctas flex flex-wrap gap-3">
          <ActionButton type="submit" data-primary="true" disabled={step !== null || !answering.length}>{press}</ActionButton>
          {canOpen && <ActionButton variant="outline" onClick={() => onDone(made)}>{made ? "Open your Cluster" : "See your Clusters"}</ActionButton>}
          {!canOpen && !existing && <ActionButton variant="outline" onClick={() => navigate("/clusters/join")}>Join a Cluster</ActionButton>}
        </div>
        <p className="max-w-2xl text-sm leading-6 text-white/80">
          Each answering app sends the question to its own AI service. It sees only the question, not your files. Nobody else sees the conversation unless you share it.
        </p>
      </form>}
    </BrandHero>
    {!working && <div className="text-sm leading-6 text-slate-600">
      {!!answering.length && <p className="max-w-3xl"><span className="font-semibold text-brand-dark">What this changes.</span> {does}</p>}
      {network && <button type="button" onClick={() => onDone(network)} className={link}>Not now</button>}
      {!existing && <div className="flex flex-wrap gap-x-6">
        <button type="button" onClick={() => navigate("/clusters/new")} className={link}>Set it up step by step instead</button>
        {manage && <button type="button" onClick={manage} className={link}>Devices and agents</button>}
      </div>}
    </div>}
    <SettingsSaveProofModal open={gate !== null} mode="verify-save" gate={gate} title="Connect your apps" confirmLabel="Connect"
      detail={does} error={proofError} pending={false}
      onCancel={() => { setGate(null); setProofError(null); }} onConfirm={credentials => void go(credentials)} />
  </>;
}

/** What someone sees before they have any Cluster. */
export function FirstCluster({ status, found, navigate, refresh, manage, ...run }: {
  status: AgentNetworkLocalStatus | null; found?: LocalApps; navigate: (path: string) => void; refresh: () => void; manage: () => void;
  onStart: () => void; onLeave: () => void; onDone: (network?: string) => void;
}) {
  const helpers = status?.startable_apps;
  return helpers?.length && status?.enrollment_auth === "cloud_dpop_v1"
    ? <NetworkConnectApps helpers={helpers} found={found} used={status.used_apps} navigate={navigate} manage={manage} {...run} />
    : <NetworkStart navigate={navigate} installable={!!helpers && !helpers.length} refresh={refresh} />;
}
