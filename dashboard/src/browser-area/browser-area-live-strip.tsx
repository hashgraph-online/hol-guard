import { useCallback, useEffect, useRef, useState } from "react";
import { HiMiniPause, HiMiniPlay, HiMiniSignal, HiMiniStop } from "react-icons/hi2";

import { BrowserProtectionApiError } from "./browser-area-api";
import type { ChangeRequest } from "./browser-area-change";
import {
  controlLive,
  fetchLiveSessions,
  type BrowserLiveControl,
  type BrowserLiveSession,
  type BrowserLiveStep,
} from "./browser-area-live-api";
import { runsAtText } from "../browser-call/browser-runs-at";
import { browserErrorMessage } from "./browser-area-model";
import { ACTION, Empty, Section } from "./browser-area-rows";

/** The strip shows a session within a second of its first browser step. */
const POLL_MS = 1000;

const BROWSER_LABEL: Record<string, string> = {
  isolated: "Throwaway browser",
  dedicated: "Separate browser profile",
  shared: "Your own browser",
  "remote-debugging": "Your own browser, through its debugging port",
  provider: "Browser at a provider",
};

const VERB_LABEL: Record<string, string> = {
  open: "Opened a page",
  read: "Read a page",
  act: "Clicked or typed",
  transfer: "Moved a file",
  control: "Controlled the browser",
  moved: "The page moved to",
  pay: "Payment step",
  delete: "Delete step",
  send: "Send step",
  "sign-in": "Sign-in step",
  "grant-access": "Access grant",
  "security-setting": "Security setting",
  install: "Install step",
};

const ASK_LABEL: Record<string, string> = {
  open: "Open a page",
  read: "Read a page",
  act: "Click or type",
  transfer: "Move a file",
  control: "Control the browser",
};

const STATE_LABEL = { running: "Active", paused: "Paused", stopped: "Stopped" } as const;
const STATE_TONE = {
  running: "bg-brand-green-bg text-brand-green-text",
  paused: "bg-brand-attention-bg text-brand-attention-text",
  stopped: "bg-slate-100 text-brand-dark/70",
} as const;

export function browserKindLabel(browser: string): string {
  return BROWSER_LABEL[browser] ?? "Browser not known";
}

function codeOf(error: unknown): string {
  return error instanceof BrowserProtectionApiError ? error.code : "browser_request_failed";
}

function doneText(control: BrowserLiveControl, grantsLeft: number): string {
  if (control.action === "continue") return "The session can use the browser again.";
  if (control.action === "pause") return "The session is paused. Guard refuses its browser steps until you continue it.";
  const stopped = "all" in control ? "Every browser session is stopped." : "The session is stopped. It cannot use the browser again.";
  return grantsLeft === 0 ? stopped : `${stopped} Some of its grants could not be removed, but a stopped session cannot use them.`;
}

export type LiveStripState = {
  /** Null until the first answer. */
  sessions: BrowserLiveSession[] | null;
  loadError: string | null;
  busy: boolean;
  message: { text: string; tone: "done" | "error" } | null;
  control: (control: BrowserLiveControl) => void;
};

/** Reads the live sessions once a second while the page is visible. */
export function useLiveStrip(onChanged: () => void): LiveStripState {
  const [sessions, setSessions] = useState<BrowserLiveSession[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<LiveStripState["message"]>(null);
  // A read that began before a change was made would bring the old state back.
  const generation = useRef(0);

  const read = useCallback(async (): Promise<void> => {
    const started = generation.current;
    try {
      const next = await fetchLiveSessions();
      if (started !== generation.current) return;
      setSessions(next);
      setLoadError(null);
    } catch (error: unknown) {
      if (started === generation.current) setLoadError(codeOf(error));
    }
  }, []);

  useEffect(() => {
    let live = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      if (document.visibilityState !== "hidden") await read();
      if (live) timer = setTimeout(() => void tick(), POLL_MS);
    };
    void tick();
    return () => {
      live = false;
      generation.current += 1;
      clearTimeout(timer);
    };
  }, [read]);

  const control = useCallback(
    (request: BrowserLiveControl) => {
      setBusy(true);
      setMessage(null);
      controlLive(request)
        .then(
          ({ grantsLeft }) => {
            setMessage({ text: doneText(request, grantsLeft), tone: "done" });
            onChanged();
          },
          (error: unknown) => setMessage({ text: browserErrorMessage(codeOf(error)), tone: "error" }),
        )
        .finally(() => {
          // The buttons come back with the answer. A slow refresh must not hold Stop.
          generation.current += 1;
          setBusy(false);
          void read();
        });
    },
    [onChanged, read],
  );
  return { sessions, loadError, busy, message, control };
}

function Steps(props: { steps: BrowserLiveStep[]; labels: Record<string, string> }) {
  return (
    <ol className="mt-1 space-y-1">
      {props.steps.map((step, index) => (
        <li key={`${index}-${step.verb}-${step.atMs}`} className="grid grid-cols-[1fr_auto] gap-x-3 text-sm text-brand-dark/80">
          <span className="min-w-0">
            {props.labels[step.verb] ?? VERB_LABEL[step.verb] ?? step.verb}
            {step.site === null ? null : <span className="break-all font-mono"> {step.site}</span>}
          </span>
          {step.atMs === null ? null : (
            <time dateTime={new Date(step.atMs).toISOString()} className="tabular-nums text-brand-dark/70">
              {new Date(step.atMs).toLocaleTimeString()}
            </time>
          )}
        </li>
      ))}
    </ol>
  );
}

function SiteList(props: { title: string; none: string; sites: string[] }) {
  return (
    <div className="min-w-0">
      <h4 className="text-sm font-medium text-brand-dark">{props.title}</h4>
      {props.sites.length === 0 ? (
        <p className="mt-1 text-sm text-brand-dark/70">{props.none}</p>
      ) : (
        <ul className="mt-1 space-y-1">
          {props.sites.map((site) => (
            <li key={site} className="break-all font-mono text-sm text-brand-dark/80">
              {site}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

type Controls = {
  busy: boolean;
  onControl: (control: BrowserLiveControl) => void;
  onChange: (request: ChangeRequest) => void;
};

/** What a paused session needs from the person: go on, end it, or shut out the site behind the asks. */
function PauseCard(props: Controls & { live: BrowserLiveSession }) {
  const { live, busy } = props;
  const { session, site } = live;
  return (
    <div className="mt-3 rounded-lg bg-brand-attention-bg px-4 py-3" role="group" aria-label={`${live.harness} is paused`}>
      <p className="text-sm font-medium text-brand-attention-text">
        {live.cause === "ask-cap"
          ? `${live.harness} asked for too many browser approvals in a short time, so Guard paused it.`
          : `You paused ${live.harness}.`}
      </p>
      <p className="mt-1 text-sm text-brand-dark/80">
        {live.cause === "ask-cap" && site !== null ? (
          <>
            Most of the asks were for <span className="break-all font-mono">{site}</span>.{" "}
          </>
        ) : null}
        Its browser steps are refused until you continue. Continuing allows nothing by itself.
      </p>
      <div className="mt-3 flex flex-wrap gap-2">
        <button type="button" className={ACTION} disabled={busy} onClick={() => props.onControl({ action: "continue", session })}>
          <HiMiniPlay className="size-4" aria-hidden="true" />
          Continue
        </button>
        <button type="button" className={ACTION} disabled={busy} onClick={() => props.onControl({ action: "stop", session })}>
          <HiMiniStop className="size-4" aria-hidden="true" />
          Stop the session
        </button>
        {live.cause === "ask-cap" && site !== null ? (
          <button
            type="button"
            className={ACTION}
            disabled={busy}
            aria-label={`Block the site ${site}`}
            onClick={() => props.onChange({ kind: "block", site, resume: session })}
          >
            Block the site
          </button>
        ) : null}
      </div>
    </div>
  );
}

function LiveSession(props: Controls & { live: BrowserLiveSession }) {
  const { live, busy } = props;
  const { session } = live;
  return (
    <li className="border-b border-brand-dark/10 py-4">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-3">
        <div className="min-w-0 flex-1 basis-56">
          <h3 className="flex flex-wrap items-center gap-2 font-medium text-brand-dark">
            {live.harness}
            <span className={`rounded-full px-2 py-0.5 text-xs font-semibold ${STATE_TONE[live.state]}`}>{STATE_LABEL[live.state]}</span>
          </h3>
          <p className="mt-0.5 text-sm text-brand-dark/75">{live.provider ? runsAtText(live.provider) : browserKindLabel(live.browser)}</p>
        </div>
        {live.state === "running" ? (
          <div className="flex flex-wrap gap-2">
            <button type="button" className={ACTION} disabled={busy} aria-label={`Pause ${live.harness}`} onClick={() => props.onControl({ action: "pause", session })}>
              <HiMiniPause className="size-4" aria-hidden="true" />
              Pause
            </button>
            <button type="button" className={ACTION} disabled={busy} aria-label={`Stop ${live.harness}`} onClick={() => props.onControl({ action: "stop", session })}>
              <HiMiniStop className="size-4" aria-hidden="true" />
              Stop
            </button>
          </div>
        ) : null}
      </div>
      {live.state === "paused" ? <PauseCard {...props} /> : null}
      {live.state === "stopped" ? (
        <p className="mt-2 text-sm text-brand-dark/75">This session cannot use the browser again. A new agent session starts fresh.</p>
      ) : (
        <div className="mt-3 grid gap-4 sm:grid-cols-2">
          <SiteList title="Sites opened" none="No site yet" sites={live.readSites} />
          <SiteList title="Can act on" none="No site. Guard decides each step." sites={live.actSites} />
        </div>
      )}
      {live.asks.length === 0 ? null : (
        <div className="mt-3">
          <h4 className="text-sm font-medium text-brand-attention-text">Waiting for your answer</h4>
          <Steps steps={live.asks} labels={ASK_LABEL} />
        </div>
      )}
      {live.actions.length === 0 ? null : (
        <details className="mt-3" open={live.state === "running"}>
          <summary className="inline-flex min-h-11 cursor-pointer items-center text-sm font-medium text-brand-blue">
            Last {live.actions.length === 1 ? "step" : `${live.actions.length} steps`}
          </summary>
          <Steps steps={live.actions} labels={VERB_LABEL} />
        </details>
      )}
    </li>
  );
}

/** Says which sessions wait for the person. It stays mounted, so a reader hears a pause that arrives later. */
function pausedText(sessions: BrowserLiveSession[]): string {
  return sessions
    .filter((live) => live.state === "paused")
    .map((live) => `${live.harness} is paused in the browser.`)
    .join(" ");
}

/**
 * BPN-T071: what each agent does in a browser now, with Pause and Stop. The rows name the app, the
 * browser, sites, fixed verbs and times. Guard sends no page text and no typed text here.
 */
export function LiveStripSection(props: { state: LiveStripState; busy: boolean; onChange: (request: ChangeRequest) => void }) {
  const { sessions, loadError, message, control } = props.state;
  if (sessions === null && loadError === null) return null;
  const listed = sessions ?? [];
  const busy = props.busy || props.state.busy;
  const stoppable = listed.filter((live) => live.state !== "stopped");
  return (
    <Section
      id="browser-live"
      icon={HiMiniSignal}
      title="Live activity"
      summary="What each agent does in a browser: sites, steps and times. Stop ends the browser for that session at once."
      count={stoppable.length}
    >
      <p role="status" className="sr-only">
        {pausedText(listed)}
      </p>
      {loadError === null ? null : (
        <p role="alert" className="mb-3 text-sm font-medium text-brand-attention-text">
          Guard could not refresh live activity. {browserErrorMessage(loadError)}
        </p>
      )}
      {message === null ? null : (
        <p role={message.tone === "error" ? "alert" : "status"} className={`mb-3 text-sm font-medium ${message.tone === "error" ? "text-brand-attention-text" : "text-brand-dark"}`}>
          {message.text}
        </p>
      )}
      {stoppable.length < 2 ? null : (
        <button type="button" className={`${ACTION} mb-3`} disabled={busy} onClick={() => control({ action: "stop", all: true })}>
          <HiMiniStop className="size-4" aria-hidden="true" />
          Stop all
        </button>
      )}
      {listed.length === 0 ? null : (
        <ul className="border-t border-brand-dark/10">
          {listed.map((live) => (
            <LiveSession key={live.session} live={live} busy={busy} onControl={control} onChange={props.onChange} />
          ))}
        </ul>
      )}
      {listed.length > 0 || loadError !== null ? null : (
        <Empty icon={HiMiniSignal}>No agent used a browser in the last hour.</Empty>
      )}
    </Section>
  );
}
