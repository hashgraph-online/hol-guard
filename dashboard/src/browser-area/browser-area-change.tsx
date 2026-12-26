import { useCallback, useState } from "react";

import {
  applyBrowserChange,
  BrowserProtectionApiError,
  previewBlock,
  previewDevice,
  previewForget,
  previewHistory,
  previewRevoke,
  type BrowserChangePreview,
} from "./browser-area-api";
import { controlLive } from "./browser-area-live-api";
import { browserErrorMessage, previewQuestion, settledMessage } from "./browser-area-model";

export type ChangeRequest =
  | { kind: "revoke"; decisionId: number }
  | { kind: "history" | "device" }
  | {
      kind: "forget" | "block";
      site: string;
      /** A paused session to continue once the site is blocked. */
      resume?: string;
    };

type ChangeState =
  | { kind: "idle" }
  | { kind: "working" }
  | { kind: "confirm"; preview: BrowserChangePreview; resume?: string }
  | { kind: "message"; text: string; tone: "done" | "error" };

function codeOf(error: unknown): string {
  return error instanceof BrowserProtectionApiError ? error.code : "browser_request_failed";
}

async function previewFor(request: ChangeRequest): Promise<BrowserChangePreview> {
  switch (request.kind) {
    case "history":
      return previewHistory();
    case "device":
      return previewDevice();
    case "revoke":
      return previewRevoke(request.decisionId);
    case "forget":
      return previewForget(request.site);
    case "block":
      return previewBlock(request.site);
  }
}

const DONE_COPY: Record<BrowserChangePreview["kind"], (subject: string) => string> = {
  revoke: (subject) => `Revoked the grant for ${subject}.`,
  forget: (subject) => `Guard forgot ${subject}.`,
  block: (subject) => `${subject} is blocked for every agent.`,
  history: () => "Guard forgot the recent sessions.",
  device: () => "Guard forgot this device.",
};

/** What the applied change did, after also continuing the paused session it was made for. */
async function finish(preview: BrowserChangePreview, resume?: string, answer?: Record<string, unknown>): Promise<{ text: string; tone: "done" | "error" }> {
  if (preview.kind === "device" && answer?.forgotten !== true) {
    return { text: "Guard could not remove everything. Try again to remove the rest.", tone: "error" };
  }
  const done = preview.settled ? settledMessage(preview) : DONE_COPY[preview.kind](preview.subject);
  if (resume === undefined) return { text: done, tone: "done" };
  try {
    await controlLive({ action: "continue", session: resume });
    return { text: `${done} The session can use the browser again.`, tone: "done" };
  } catch (error) {
    return { text: `${done} The session did not continue. ${browserErrorMessage(codeOf(error))}`, tone: "error" };
  }
}

/**
 * Every change is previewed first. The preview carries a one-use proof bound to exactly what it
 * showed, and only Confirm spends it, so a change never applies without the person seeing it.
 */
export function useBrowserChange(onChanged: () => void) {
  const [state, setState] = useState<ChangeState>({ kind: "idle" });
  const start = useCallback(async (request: ChangeRequest) => {
    setState({ kind: "working" });
    try {
      const preview = await previewFor(request);
      const resume = "resume" in request ? request.resume : undefined;
      setState(preview.settled ? { kind: "message", ...(await finish(preview, resume)) } : { kind: "confirm", preview, resume });
    } catch (error) {
      setState({ kind: "message", text: browserErrorMessage(codeOf(error)), tone: "error" });
    }
  }, []);
  const confirm = useCallback(
    async (preview: BrowserChangePreview, resume?: string) => {
      setState({ kind: "working" });
      try {
        const answer = await applyBrowserChange(preview);
        setState({ kind: "message", ...(await finish(preview, resume, answer)) });
        onChanged();
      } catch (error) {
        setState({ kind: "message", text: browserErrorMessage(codeOf(error)), tone: "error" });
      }
    },
    [onChanged],
  );
  const cancel = useCallback(() => setState({ kind: "idle" }), []);
  return { state, start, confirm, cancel, busy: state.kind === "working" };
}

const BUTTON = "inline-flex min-h-11 items-center justify-center rounded-lg px-4 text-sm font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40";

export function BrowserChangePanel(props: { change: ReturnType<typeof useBrowserChange> }) {
  const { state, confirm, cancel } = props.change;
  if (state.kind === "idle") return null;
  if (state.kind === "working") {
    return (
      <p role="status" className="text-sm text-brand-dark/70">
        Asking Guard…
      </p>
    );
  }
  if (state.kind === "message") {
    return (
      <div role={state.tone === "error" ? "alert" : "status"} className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200/70 bg-white px-4 py-3">
        <p className={`text-sm ${state.tone === "error" ? "text-red-700" : "text-brand-dark"}`}>{state.text}</p>
        <button type="button" className={`${BUTTON} border border-slate-200/70 text-brand-dark`} onClick={cancel}>
          Dismiss
        </button>
      </div>
    );
  }
  return (
    <div role="alertdialog" aria-labelledby="browser-change-question" className="rounded-lg border border-brand-blue/40 bg-brand-blue/[0.04] px-4 py-3">
      <p id="browser-change-question" className="text-sm font-medium text-brand-dark">
        {previewQuestion(state.preview)}
        {state.resume === undefined ? null : " The paused session continues after that."}
      </p>
      <div className="mt-3 flex flex-wrap gap-2">
        <button type="button" className={`${BUTTON} bg-brand-blue text-white`} onClick={() => void confirm(state.preview, state.resume)}>
          Confirm
        </button>
        <button type="button" className={`${BUTTON} border border-slate-200/70 text-brand-dark`} onClick={cancel}>
          Cancel
        </button>
      </div>
    </div>
  );
}
