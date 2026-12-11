import { useId, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { AgentNetworkEnrollmentConflictError, checkAgentNetworkEnrollment, confirmAgentNetworkEnrollment, connectAgentNetworkEnrollment, quoteAgentNetworkEnrollment, type AgentNetworkEnrollment, type AgentNetworkEnrollmentConfirmation, type AgentNetworkEnrollmentQuote } from "./guard-api";

const field = "mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm";
const label = "block text-sm font-medium text-brand-dark";
const runtimeIdPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const confirmationKey = "guard-network-enrollment-confirmation-v1";

function loadConfirmation(): AgentNetworkEnrollmentConfirmation | undefined {
  try {
    const { display_name, declared_provider, quote_id, accepted_fee_credits } = JSON.parse(
      window.sessionStorage.getItem(confirmationKey) ?? "{}",
    );
    if (typeof display_name === "string" && display_name.trim() && display_name.length <= 120
      && typeof declared_provider === "string" && /^[a-z][a-z0-9_-]{0,31}$/.test(declared_provider)
      && typeof quote_id === "string" && runtimeIdPattern.test(quote_id)
      && Number.isInteger(accepted_fee_credits) && accepted_fee_credits >= 0 && accepted_fee_credits <= 2147483647) {
      return { display_name, declared_provider, quote_id, accepted_fee_credits };
    }
  } catch {
    // A tab without storage can still recover while the form remains open.
  }
}

function saveConfirmation(confirmation?: AgentNetworkEnrollmentConfirmation) {
  try {
    if (confirmation) window.sessionStorage.setItem(confirmationKey, JSON.stringify(confirmation));
    else window.sessionStorage.removeItem(confirmationKey);
  } catch {
    // Keep in-memory confirmation available when storage is disabled.
  }
}

export function NetworkEnrollmentPanel() {
  const id = useId();
  const [ownerKey, setOwnerKey] = useState("");
  const [name, setName] = useState("");
  const [provider, setProvider] = useState("other");
  const [quote, setQuote] = useState<AgentNetworkEnrollmentQuote>();
  const [confirmation, setConfirmation] = useState(loadConfirmation);
  const [confirmationRejected, setConfirmationRejected] = useState(false);
  const [confirmationRuntime, setConfirmationRuntime] = useState<string>();
  const [runtime, setRuntime] = useState<AgentNetworkEnrollment>();
  const [runtimeId, setRuntimeId] = useState("");
  const [checking, setChecking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [connected, setConnected] = useState(false);
  const [error, setError] = useState("");
  const fee = quote?.registration_fee_credits;
  const keyValid = /^[!-~]{1,512}$/.test(ownerKey);
  const pending = runtime?.registration === "pending";
  const statusMode = checking || pending;

  function clearConfirmation() {
    saveConfirmation();
    setConfirmation(undefined);
    setConfirmationRejected(false);
    setConfirmationRuntime(undefined);
  }

  function showRegistration(next: AgentNetworkEnrollment) {
    setRuntime(next);
    setRuntimeId(next.runtime_id);
    setQuote(undefined);
    if (next.registration === "failed") setOwnerKey("");
  }

  async function connect() {
    if (!runtime || !keyValid || connected) return;
    setBusy(true);
    setError("");
    try {
      await connectAgentNetworkEnrollment(ownerKey, runtime.runtime_id);
      setConnected(true);
      setOwnerKey("");
    } catch {
      setError("Guard could not connect this agent. You can retry without registering again.");
    } finally {
      setBusy(false);
    }
  }

  async function submit() {
    setBusy(true);
    setError("");
    const exact = confirmation ?? (quote && fee != null ? {
      display_name: name.trim(), declared_provider: provider,
      quote_id: quote.quote_id, accepted_fee_credits: fee,
    } : undefined);
    try {
      if (statusMode) {
        const current = await checkAgentNetworkEnrollment(ownerKey, runtimeId);
        if (current.runtime_id === confirmationRuntime && current.registration !== "pending") clearConfirmation();
        showRegistration(current);
      } else if (exact) {
        if (!confirmation && quote && Date.parse(quote.expires_at) <= Date.now()) {
          setQuote(undefined);
          setError("That quote expired. Request a fresh quote.");
          return;
        }
        saveConfirmation(exact);
        setConfirmation(exact);
        setConfirmationRejected(false);
        setQuote(undefined);
        const registered = await confirmAgentNetworkEnrollment(ownerKey, exact);
        if (registered.registration === "pending") setConfirmationRuntime(registered.runtime_id);
        else clearConfirmation();
        showRegistration(registered);
      } else {
        const next = await quoteAgentNetworkEnrollment(ownerKey);
        if (next.registration_fee_credits == null) setError("New registration is unavailable for this account right now.");
        else setQuote(next);
      }
    } catch (failure) {
      if (failure instanceof AgentNetworkEnrollmentConflictError) {
        setConfirmationRejected(true);
        setError("Broker rejected this confirmation. Check for an existing registration before starting over.");
      } else if (!statusMode && exact) {
        setError("Guard could not confirm the outcome. Retry this saved registration with the same Broker account.");
      } else {
        setError("Guard could not complete this request. Check your Broker API key and try again.");
      }
    } finally {
      setBusy(false);
    }
  }

  const action = statusMode ? "Check registration" : confirmation ? "Retry saved registration" : fee == null ? "Get registration quote" : `Register for ${fee} ${fee === 1 ? "credit" : "credits"}`;
  const ready = keyValid && (statusMode ? runtimeIdPattern.test(runtimeId) : !!confirmation || !!name.trim());

  return <section className="rounded-2xl border border-slate-200 bg-white p-5" aria-labelledby={`${id}-heading`}>
    <h3 id={`${id}-heading`} className="font-semibold text-brand-dark">Register an agent with Broker</h3>
    {runtime?.registration === "registered" ? <div role="status">
      <p className="mt-2 text-sm text-slate-600">{connected ? "Agent connected. It can use the relay when it joins a Network." : "Agent registered. Connect it to Guard to use the relay."}</p>
      <p className="mt-2 break-all select-all font-mono text-sm text-brand-dark">{runtime.uaid}</p>
      {error && <p className="mt-3 text-sm text-amber-900" role="alert">{error}</p>}
      <div className="mt-3 flex flex-wrap gap-3">
        {!connected && <ActionButton disabled={busy || !keyValid} onClick={() => void connect()}>{busy ? "Connecting…" : "Connect agent"}</ActionButton>}
        <ActionButton variant="quiet" disabled={busy} onClick={() => { setRuntime(undefined); setChecking(false); setConnected(false); setOwnerKey(""); setError(""); }}>Register another agent</ActionButton>
      </div>
    </div> : <form className="mt-4" aria-busy={busy} onSubmit={(event) => { event.preventDefault(); if (ready && !busy) void submit(); }}>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className={`${label} sm:col-span-2`} htmlFor={`${id}-key`}>Broker API key
          <input id={`${id}-key`} type="password" autoComplete="off" className={field} value={ownerKey}
            disabled={busy || !!quote} maxLength={512} onChange={(event) => setOwnerKey(event.target.value)} />
        </label>
        {statusMode ? <label className={`${label} sm:col-span-2`} htmlFor={`${id}-runtime`}>Registration ID
          <input id={`${id}-runtime`} className={field} value={runtimeId} disabled={busy} maxLength={36} onChange={(event) => setRuntimeId(event.target.value)} />
        </label> : confirmation ? <p className="text-sm text-slate-600 sm:col-span-2">
          Retry the saved quote for <strong>{confirmation.display_name}</strong> ({confirmation.accepted_fee_credits} credits) with the same Broker account.
        </p> : <>
          <label className={label} htmlFor={`${id}-name`}>Agent name
            <input id={`${id}-name`} className={field} value={name} disabled={busy || !!quote} maxLength={120} onChange={(event) => setName(event.target.value)} />
          </label>
          <label className={label} htmlFor={`${id}-provider`}>Agent app
            <select id={`${id}-provider`} className={field} value={provider} disabled={busy || !!quote} onChange={(event) => setProvider(event.target.value)}>
              <option value="other">Claude Code, Codex, or another app</option><option value="openclaw">OpenClaw</option>
              <option value="dot">ChatGPT Dot</option><option value="grok">Grok</option><option value="muse">Muse</option><option value="api">API client</option>
            </select>
          </label>
        </>}
      </div>
      {pending && <p className="mt-3 text-sm text-slate-600" role="status">{runtime?.awaiting_credits
        ? "Add credits to your Broker account. Registration will resume when the balance covers the quote."
        : "Registration is pending. Save the registration ID to check it later."}</p>}
      {runtime?.registration === "failed" && <p className="mt-3 text-sm text-slate-600" role="status">Registration failed. Request a new quote to try again.</p>}
      {fee != null && <p className="mt-3 text-sm text-slate-600" role="status">Broker charges the quoted credits after it registers the agent.</p>}
      {error && <p className="mt-3 text-sm text-amber-900" role="alert">{error}</p>}
      <div className="mt-4 flex flex-wrap gap-3">
        <ActionButton type="submit" disabled={!ready || busy}>{busy ? "Working…" : action}</ActionButton>
        <ActionButton type="button" variant="quiet" disabled={busy} onClick={() => {
          if (quote) setQuote(undefined);
          else { setChecking(!statusMode); setRuntime(undefined); }
          setError("");
        }}>{quote ? "Edit details" : statusMode ? confirmation ? "Back to saved registration" : "New registration" : "Check an existing registration"}</ActionButton>
        {confirmationRejected && !statusMode && <ActionButton type="button" variant="quiet" disabled={busy} onClick={() => {
          clearConfirmation(); setError("");
        }}>Clear rejected confirmation</ActionButton>}
      </div>
    </form>}
  </section>;
}
