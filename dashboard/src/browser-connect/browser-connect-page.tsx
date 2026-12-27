import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { HiMiniCheckCircle, HiMiniExclamationTriangle, HiMiniShieldCheck } from "react-icons/hi2";

import {
  browserConnectPath,
  BrowserConnectError,
  confirmBrowserConnect,
  CONNECT_HARNESSES,
  previewBrowserConnect,
  type BrowserConnectPreview,
  type BrowserConnectTarget,
} from "./browser-connect-api";
import { PinDriverLink } from "./pin-driver-link";
import { readGuardToken } from "../guard-api";
import { dashboardSessionScope } from "../dashboard-session-scope";

type PageState =
  | { kind: "loading" }
  | { kind: "failed"; message: string }
  | { kind: "ready"; preview: BrowserConnectPreview }
  | { kind: "connected"; preview: BrowserConnectPreview; driverRecorded: boolean; wrote: string[] }
  | { kind: "cancelled" };

/**
 * Whether this tab holds a connect link's session. That session reaches only
 * the driver and AI tool its link names, so the page offers no other AI tool
 * and no way into the rest of the dashboard.
 */
export function connectLinkBound(): boolean {
  return dashboardSessionScope(readGuardToken())?.kind === "connect";
}

const BUTTON =
  "inline-flex min-h-11 items-center justify-center rounded-xl px-4 text-sm font-semibold focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand-blue disabled:cursor-not-allowed disabled:opacity-60";
const PRIMARY = `${BUTTON} bg-brand-blue text-white hover:bg-brand-dark`;
const SECONDARY = `${BUTTON} border border-brand-dark/15 bg-white text-brand-dark hover:bg-slate-50`;

/** What went wrong, in words the person can act on. */
export function connectFailureMessage(error: unknown): string {
  if (error instanceof BrowserConnectError) {
    if (error.code === "settings_changed") {
      return "The settings file changed after this preview, so nothing was written. Review the change again.";
    }
    if (error.code === "browser_proof_invalid") {
      return "This confirmation expired or was already used. Review the change again.";
    }
    if (error.code === "driver_unknown" || error.code === "harness_unknown" || error.code === "invalid_request") {
      return "This link names a driver or AI tool Guard cannot connect. Ask the agent for a new link.";
    }
    if (error.status === 401 || error.status === 403) {
      return "This link has expired, or it was made for a different driver or AI tool. Ask the agent for a new one, or run hol-guard browser connect again.";
    }
    if (error.message && error.message !== error.code) return error.message;
  }
  return "HOL Guard could not read the AI tool's settings. Try again.";
}

function Heading(props: { target: BrowserConnectTarget; preview: BrowserConnectPreview | null }) {
  const driver = props.preview?.driverLabel ?? "a browser driver";
  const harness = props.preview?.harnessLabel ?? CONNECT_HARNESSES.find((h) => h.id === props.target.harness)?.label ?? props.target.harness;
  return (
    <header>
      <p className="text-sm font-semibold text-brand-blue">Browser driver</p>
      <h1 id="browser-connect-heading" className="mt-1 text-2xl font-semibold tracking-tight text-balance text-brand-dark">
        Connect {driver} to {harness}
      </h1>
    </header>
  );
}

function HarnessSwitch(props: { target: BrowserConnectTarget; disabled: boolean; bound: boolean; onNavigate: (pathname: string) => void }) {
  if (props.bound) return null;
  return (
    <nav aria-label="AI tool" className="mt-5 flex flex-wrap gap-2">
      {CONNECT_HARNESSES.map((harness) => {
        const current = harness.id === props.target.harness;
        return (
          <button
            key={harness.id}
            type="button"
            aria-current={current ? "page" : undefined}
            disabled={props.disabled}
            className={`${BUTTON} min-h-9 rounded-full px-3.5 ${current ? "bg-brand-dark text-white" : "border border-brand-dark/15 bg-white text-brand-dark hover:bg-slate-50"}`}
            onClick={() => { if (!current) props.onNavigate(browserConnectPath({ ...props.target, harness: harness.id })); }}
          >{harness.label}</button>
        );
      })}
    </nav>
  );
}

function Fact(props: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-1 py-3 sm:grid-cols-[10rem_1fr] sm:gap-4">
      <dt className="text-sm font-medium text-brand-dark/70">{props.label}</dt>
      <dd className="min-w-0 text-sm text-brand-dark">{props.children}</dd>
    </div>
  );
}

function ChangeFacts(props: { preview: BrowserConnectPreview }) {
  const { preview } = props;
  return (
    <dl className="mt-6 divide-y divide-brand-dark/10 border-y border-brand-dark/10">
      <Fact label="Settings file">
        <code className="break-all font-mono text-[0.8125rem]">{preview.settingsPath}</code>
        {preview.action === "create_file" ? <span className="ml-2 text-brand-dark/70">(new file)</span> : null}
      </Fact>
      <Fact label="Server name"><code className="font-mono text-[0.8125rem]">{preview.serverName}</code></Fact>
      {preview.pin ? <Fact label="Version"><PinFact pin={preview.pin} /></Fact> : null}
      {preview.pinnedEntry ? null : <Fact label="Browser profile">
        {preview.isolatedProfile ? (
          <span className="inline-flex items-start gap-1.5">
            <HiMiniShieldCheck aria-hidden className="mt-0.5 size-4 shrink-0 text-brand-green-text" />
            <span>Isolated. Each session starts a fresh browser, so the agent never reaches your signed-in profile.</span>
          </span>
        ) : "Uses the driver's default profile."}
      </Fact>}
    </dl>
  );
}

function PinFact(props: { pin: NonNullable<BrowserConnectPreview["pin"]> }) {
  const { pin } = props;
  const published = pin.publishedAt ? new Date(pin.publishedAt) : null;
  return (
    <span>
      <code className="font-mono text-[0.8125rem]">{pin.version}</code>
      <span className="ml-2 text-brand-dark/70">
        {pin.shipped ? "(the version this Guard release ships)" : "(chosen by hand)"}
      </span>
      {published && !Number.isNaN(published.getTime()) ? (
        <span className="block text-brand-dark/70">Published {published.toISOString().slice(0, 10)}</span>
      ) : null}
      {pin.samePublisher === true && !pin.shipped ? (
        <span className="block text-brand-dark/70">Same publisher as the version Guard ships.</span>
      ) : null}
    </span>
  );
}

/** The confirm button's words for a new entry or a re-pin, and while it runs. */
function confirmLabel(preview: BrowserConnectPreview, repin: boolean, busy: boolean): string {
  if (busy) return repin ? "Pinning…" : "Connecting…";
  if (repin) return `Pin version ${preview.pin?.version ?? ""}`.trim();
  return `Connect ${preview.driverLabel}`;
}

/** Reasons to look twice at a version chosen by hand, shown before Connect or Record. */
function PinWarnings(props: { preview: BrowserConnectPreview }) {
  const warnings = props.preview.pin?.warnings ?? [];
  if (warnings.length === 0) return null;
  return (
    <Notice tone="attention" role="status">
      <p className="font-semibold">Check this version before you connect it.</p>
      {warnings.map((warning) => <p key={warning}>{warning}</p>)}
    </Notice>
  );
}

/** The one word that changes in the person's own entry. The rest of the entry is not repeated. */
function changeSentence(preview: BrowserConnectPreview): string {
  const settings = `${preview.harnessLabel}'s settings`;
  if (preview.pinnedEntry) {
    return `Guard changes only the package version in your ${preview.pinnedEntry.name} entry in ${settings}, and records that version.`;
  }
  if (preview.action === "repin") {
    return `Guard changes the version its ${preview.driverLabel} entry starts in ${settings}, and records the new version.`;
  }
  return `Guard adds one MCP server entry to ${settings}.`;
}

function PinnedChange(props: { entry: NonNullable<BrowserConnectPreview["pinnedEntry"]> }) {
  const { name, from, to } = props.entry;
  return (
    <figure className="mt-6">
      <figcaption className="text-sm font-medium text-brand-dark">The one change in {name}</figcaption>
      <pre className="mt-2 overflow-x-auto rounded-xl bg-slate-950 p-4 font-mono text-[0.8125rem] leading-6 text-slate-100">
        {`- ${from}\n+ ${to}`}
      </pre>
    </figure>
  );
}

function EntryPreview(props: { preview: BrowserConnectPreview; caption: string }) {
  return (
    <figure className="mt-6">
      <figcaption className="text-sm font-medium text-brand-dark">{props.caption}</figcaption>
      <pre className="mt-2 overflow-x-auto rounded-xl bg-slate-950 p-4 font-mono text-[0.8125rem] leading-6 text-slate-100">
        {JSON.stringify({ [props.preview.serverName]: props.preview.entry }, null, 2)}
      </pre>
    </figure>
  );
}

function Notice(props: { tone: "safe" | "attention"; children: ReactNode; role?: "status" | "alert" }) {
  const Icon = props.tone === "safe" ? HiMiniCheckCircle : HiMiniExclamationTriangle;
  const colors = props.tone === "safe" ? "border-emerald-200 bg-emerald-50 text-emerald-900" : "border-amber-200 bg-amber-50 text-amber-900";
  return (
    <div role={props.role} className={`mt-6 flex gap-3 rounded-xl border px-4 py-3 text-sm leading-6 ${colors}`}>
      <Icon aria-hidden className="mt-1 size-4 shrink-0" />
      <div className="min-w-0">{props.children}</div>
    </div>
  );
}

/** The page a `hol-guard browser connect` link opens: one previewed MCP entry, written after one confirmation. */
export function BrowserConnectPage(props: { target: BrowserConnectTarget; onNavigate: (pathname: string) => void; bound?: boolean }) {
  const { target, onNavigate } = props;
  const [bound] = useState(() => props.bound ?? connectLinkBound());
  const { driver, harness, version } = target;
  const [page, setPage] = useState<PageState>({ kind: "loading" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Any failed confirmation spends its challenge, so the only way on is a
  // fresh preview, whatever the failure said.
  const [confirmFailed, setConfirmFailed] = useState(false);

  // Only the latest preview may land: an earlier one, for the AI tool the
  // person just switched away from, must never become what Connect writes.
  const latest = useRef(0);
  const load = useCallback(async () => {
    const request = ++latest.current;
    setPage({ kind: "loading" });
    setError(null);
    setConfirmFailed(false);
    try {
      const preview = await previewBrowserConnect({ driver, harness, version });
      if (request === latest.current) setPage({ kind: "ready", preview });
    } catch (caught) {
      if (request === latest.current) setPage({ kind: "failed", message: connectFailureMessage(caught) });
    }
  }, [driver, harness, version]);

  useEffect(() => { void load(); }, [load]);

  const confirm = useCallback(async (preview: BrowserConnectPreview) => {
    setBusy(true);
    setError(null);
    try {
      const { driverRecorded, wrote } = await confirmBrowserConnect(preview, version);
      setPage({ kind: "connected", preview, driverRecorded, wrote });
    } catch (caught) {
      setError(connectFailureMessage(caught));
      setConfirmFailed(true);
    } finally {
      setBusy(false);
    }
  }, [version]);

  const preview = page.kind === "ready" || page.kind === "connected" ? page.preview : null;
  const cancel = useCallback(() => {
    if (bound) setPage({ kind: "cancelled" });
    else onNavigate("/extensions");
  }, [bound, onNavigate]);

  return (
    <section className="mx-auto w-full max-w-2xl pt-6" aria-labelledby="browser-connect-heading" aria-busy={page.kind === "loading" || busy}>
      <Heading target={target} preview={preview} />
      <HarnessSwitch target={target} disabled={busy} bound={bound} onNavigate={onNavigate} />
      {page.kind === "loading" ? <p className="mt-6 text-base text-brand-dark/80">Reading the AI tool's settings.</p> : null}
      {page.kind === "failed" ? (
        <>
          <Notice tone="attention" role="alert">{page.message}</Notice>
          <button type="button" className={`${PRIMARY} mt-6`} onClick={() => { void load(); }}>Try again</button>
        </>
      ) : null}
      {page.kind === "connected" ? <ConnectedBody preview={page.preview} driverRecorded={page.driverRecorded} wrote={page.wrote} /> : null}
      {page.kind === "cancelled" ? (
        <Notice tone="safe" role="status">
          <p className="font-semibold">Cancelled. Nothing was written.</p>
          <p>You can close this tab. To connect later, ask the agent for a new link.</p>
        </Notice>
      ) : null}
      {page.kind === "ready" ? (
        <ReadyBody preview={page.preview} busy={busy} error={error} confirmFailed={confirmFailed} onConfirm={confirm} onReload={load} onCancel={cancel} />
      ) : null}
    </section>
  );
}

/** The result of a confirmation, with the entries it did not change. */
export function ConnectedBody(props: { preview: BrowserConnectPreview; driverRecorded: boolean; wrote: string[] }) {
  const { preview } = props;
  return (
    <>
      <Notice tone="safe" role="status">
        <p className="font-semibold">{preview.driverLabel} is connected to {preview.harnessLabel}.</p>
        <p>{preview.restartNote}</p>
      </Notice>
      <p className="mt-4 text-sm leading-6 text-brand-dark/75">
        Guard reviews the agent's browser actions like any other action.{" "}
        {preview.recordsOnly ? "The settings file was not changed." : "A copy of the previous settings file is kept in Guard's backups."}
      </p>
      <WroteList lines={props.wrote} />
      {props.driverRecorded ? null : (
        <Notice tone="attention" role="status">
          <p className="font-semibold">Guard could not record this version yet.</p>
          <p>Until it does, Guard asks each time {preview.harnessLabel} starts {preview.driverLabel}. Open this link again to record it.</p>
        </Notice>
      )}
      <OtherEntries preview={preview} />
    </>
  );
}

/** What other entries still start after this change, which Guard leaves as they are. */
function OtherEntries(props: { preview: BrowserConnectPreview }) {
  const { floatingEntries, pinNote, unrecordedNote } = props.preview;
  if (floatingEntries.length === 0 && !unrecordedNote) return null;
  return (
    <Notice tone="attention" role="status">
      <p className="font-semibold">Guard leaves your other entries for this driver as they are.</p>
      {floatingEntries.length > 0 ? <p>{floatingEntries.join(", ")}: {pinNote}</p> : null}
      {unrecordedNote ? <p>{unrecordedNote}</p> : null}
    </Notice>
  );
}

export function ReadyBody(props: {
  preview: BrowserConnectPreview;
  busy: boolean;
  error: string | null;
  confirmFailed: boolean;
  onConfirm: (preview: BrowserConnectPreview) => Promise<void>;
  onReload: () => Promise<void>;
  onCancel: () => void;
}) {
  const { preview } = props;
  if (preview.action === "already_connected" && !preview.recordsOnly && preview.floatingEntries.length > 0) {
    return (
      <Notice tone="attention" role="status">
        <p className="font-semibold">Connected as {preview.floatingEntries.join(", ")}, but not on the version Guard connects.</p>
        {preview.pinNote && !preview.pinOffer ? <p>{preview.pinNote}</p> : null}
        {preview.pinOffer ? (
          <>
            <p>The {preview.pinOffer.entry} entry can start any newer version. Pinning changes only the version in it.</p>
            <p className="my-3">
              <PinDriverLink className={PRIMARY} driver={preview.driverId} harness={preview.harness} version={preview.pinOffer.version}>
                Pin this driver
              </PinDriverLink>
            </p>
          </>
        ) : null}
        {preview.unrecordedNote ? <p>{preview.unrecordedNote}</p> : null}
        <p>Settings file: {preview.settingsPath}</p>
        <p>{preview.restartNote}</p>
      </Notice>
    );
  }
  if (preview.action === "already_connected" && preview.recordsOnly) {
    return (
      <>
        <Notice tone="attention" role="status">
          <p className="font-semibold">Connected{preview.connectedAs.length ? ` as ${preview.connectedAs.join(", ")}` : ""}, but Guard has not recorded this version yet.</p>
          <p>Until it does, Guard asks each time {preview.harnessLabel} starts {preview.driverLabel}. Recording it changes no settings.</p>
        </Notice>
        {preview.pin ? <dl className="mt-6 border-y border-brand-dark/10"><Fact label="Version"><PinFact pin={preview.pin} /></Fact></dl> : null}
        <PinWarnings preview={preview} />
        <OtherEntries preview={preview} />
        {props.error ? <Notice tone="attention" role="alert">{props.error}</Notice> : null}
        <div className="mt-6 flex flex-col-reverse gap-3 sm:flex-row">
          <button type="button" className={SECONDARY} disabled={props.busy} onClick={props.onCancel}>Cancel</button>
          {props.confirmFailed ? (
            <button type="button" className={PRIMARY} disabled={props.busy} onClick={() => { void props.onReload(); }}>Review again</button>
          ) : (
            <button type="button" className={PRIMARY} disabled={props.busy || preview.challenge === null} onClick={() => { void props.onConfirm(preview); }}>
              {props.busy ? "Recording…" : "Record this version"}
            </button>
          )}
        </div>
      </>
    );
  }
  if (preview.action === "already_connected" && preview.unrecordedNote) {
    return (
      <Notice tone="attention" role="status">
        <p className="font-semibold">Connected{preview.connectedAs.length ? ` as ${preview.connectedAs.join(", ")}` : ""}, but Guard has not recorded version {preview.unrecordedVersion}.</p>
        <p>{preview.unrecordedNote}</p>
      </Notice>
    );
  }
  if (preview.action === "already_connected") {
    return (
      <Notice tone="safe" role="status">
        <p className="font-semibold">Already connected{preview.connectedAs.length ? ` as ${preview.connectedAs.join(", ")}` : ""}.</p>
        <p>Nothing needs to change. {preview.restartNote}</p>
      </Notice>
    );
  }
  if (preview.action === "conflict" || preview.action === "unreadable") {
    return (
      <>
        <Notice tone="attention" role="alert">
          <p className="font-semibold">Guard cannot add this entry without changing other settings.</p>
          {preview.problem ? <p>{preview.problem}</p> : null}
        </Notice>
        <ChangeFacts preview={preview} />
        <EntryPreview preview={preview} caption="The entry Guard would have added" />
      </>
    );
  }
  const repin = preview.action === "repin";
  const pinned = preview.pinnedEntry;
  return (
    <>
      <p className="mt-6 max-w-prose text-base leading-7 text-brand-dark/80">
        {changeSentence(preview)}{" "}
        Other settings stay as they are, and Guard keeps a copy of the old file.
      </p>
      <ChangeFacts preview={preview} />
      <PinWarnings preview={preview} />
      <OtherEntries preview={preview} />
      {pinned ? <PinnedChange entry={pinned} /> : null}
      {pinned ? null : <EntryPreview preview={preview} caption={repin ? "Entry after the change" : "Entry to add"} />}
      <p className="mt-6 text-sm leading-6 text-brand-dark/75">{preview.restartNote}</p>
      {props.error ? <Notice tone="attention" role="alert">{props.error}</Notice> : null}
      <div className="mt-6 flex flex-col-reverse gap-3 sm:flex-row">
        <button type="button" className={SECONDARY} disabled={props.busy} onClick={props.onCancel}>Cancel</button>
        {props.confirmFailed ? (
          <button type="button" className={PRIMARY} disabled={props.busy} onClick={() => { void props.onReload(); }}>Review again</button>
        ) : (
          <button type="button" className={PRIMARY} disabled={props.busy || preview.challenge === null} onClick={() => { void props.onConfirm(preview); }}>
            {confirmLabel(preview, repin, props.busy)}
          </button>
        )}
      </div>
    </>
  );
}

/** What the confirmed connect changed, file by file, as Guard reported it. */
export function WroteList(props: { lines: string[] }) {
  if (props.lines.length === 0) return null;
  return (
    <div className="mt-4">
      <h2 className="text-sm font-semibold text-brand-dark">What Guard changed</h2>
      <ul className="mt-2 list-disc space-y-1 pl-5 text-sm leading-6 text-brand-dark/80">
        {props.lines.map((line) => <li key={line} className="break-words">{line}</li>)}
      </ul>
    </div>
  );
}
