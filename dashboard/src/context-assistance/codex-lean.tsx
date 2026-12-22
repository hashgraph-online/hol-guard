import { useEffect, useState } from "react";
import { ActionButton } from "../approval-center-primitives";
import { isGuardDemoMode } from "../guard-demo";
import type { GuardApprovalGatePublicConfig } from "../guard-types";
import { SettingsSaveProofModal } from "../settings-save-proof-modal";
import { SettingsFormSection } from "../settings/settings-row-primitives";
import { ContextAssistanceApiError } from "./api";
import { CODEX_LEAN_LIMIT, readCodexLean, setCodexLean, type CodexLeanState } from "./codex-lean-api";
import type { ContextProof } from "./workspaces-api";

type Props = { gate: GuardApprovalGatePublicConfig | null; disabled: boolean };
type Proof = { enabled: boolean; error: string | null };

function message(cause: unknown): string {
  return cause instanceof ContextAssistanceApiError ? cause.message : "Guard could not reach your Codex config. Refresh and try again.";
}

const SUMMARY = "Codex knows the older turns only from that summary";
const TRADE = `In Guard's tests at ${CODEX_LEAN_LIMIT.toLocaleString("en-US")} tokens, long chats cost 19–54% less. ${SUMMARY}, and it passed 76% of the checks, against 81% without it.`;
const UNTESTED = `${SUMMARY}. Guard's savings figures are for ${CODEX_LEAN_LIMIT.toLocaleString("en-US")} tokens, not this size: turn it off and on again to use that.`;

/** What the page says about a chat limit in the Codex config, or the lack of one. */
export function codexLeanCaption({ state, limit }: CodexLeanState): string {
  const size = `${(limit ?? CODEX_LEAN_LIMIT).toLocaleString("en-US")} tokens`;
  if (state === "on") return `On. Codex sums up the older turns once a chat passes ${size}. ${limit === CODEX_LEAN_LIMIT ? TRADE : UNTESTED}`;
  if (state === "yours") return "Your Codex config has a summary size you set, so Guard left it as it is.";
  return `Off. Turn it on to have Codex sum up the older turns once a chat passes ${size}. ${TRADE}`;
}

function buttonLabel(saving: boolean, on: boolean): string {
  if (saving) return "Saving…";
  return on ? "Turn off" : "Turn on";
}

/**
 * Every request sends the whole chat again, so a long chat costs less once Codex sums up its
 * older turns. That also takes detail away, so Guard never turns this on by itself: the page
 * states both and leaves the choice to the user. Guard writes one line to the Codex config
 * and never changes a size the user wrote.
 */
export function CodexLeanSessions({ gate, disabled }: Props) {
  const [state, setState] = useState<CodexLeanState | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [proof, setProof] = useState<Proof | null>(null);
  const demo = isGuardDemoMode();

  useEffect(() => {
    if (demo) return;
    const controller = new AbortController();
    // A read that fails shows nothing: the page cannot tell whose size is in the config.
    readCodexLean(controller.signal).then(setState, () => undefined);
    return () => controller.abort();
  }, [demo]);

  async function save(enabled: boolean, credentials?: ContextProof) {
    setSaving(true);
    setError(null);
    try {
      setState(await setCodexLean(enabled, credentials));
      setProof(null);
    } catch (cause) {
      if (cause instanceof ContextAssistanceApiError && cause.code.startsWith("approval")) {
        setProof({ enabled, error: credentials ? "That approval did not work. Try again." : null });
      } else {
        setProof(null);
        setError(message(cause));
      }
    } finally {
      setSaving(false);
    }
  }

  if (demo || state === null) return null;
  const on = state.state === "on";
  const next = !on;
  return <>
    <SettingsFormSection title="Shorter Codex chats">
      <div className="flex flex-wrap items-center justify-between gap-3 py-3">
        <p className="guard-settings-caption max-w-prose">{codexLeanCaption(state)}</p>
        {state.state === "yours" ? null : (
          <ActionButton variant="outline" disabled={disabled || saving}
            onClick={() => { if (gate?.enabled) setProof({ enabled: next, error: null }); else void save(next); }}>
            {buttonLabel(saving, on)}
          </ActionButton>
        )}
      </div>
      {error ? <p role="alert" className="guard-settings-caption pb-3 text-amber-800">{error}</p> : null}
    </SettingsFormSection>
    <SettingsSaveProofModal open={proof !== null} mode="verify-save" gate={gate}
      title={proof?.enabled ? "Approve shorter Codex chats" : "Approve turning off shorter Codex chats"}
      detail={proof?.enabled
        ? `Guard adds one line to your Codex config that makes Codex sum up a chat once it passes ${CODEX_LEAN_LIMIT.toLocaleString("en-US")} tokens.`
        : "Guard removes the line it added to your Codex config. A size you set yourself stays."}
      confirmLabel={proof?.enabled ? "Turn on" : "Turn off"} error={proof?.error ?? null} pending={saving}
      onCancel={() => setProof(null)}
      onConfirm={(credentials) => { void save(proof?.enabled ?? false, { currentPassword: credentials.currentPassword, totpCode: credentials.totpCode }); }} />
  </>;
}
