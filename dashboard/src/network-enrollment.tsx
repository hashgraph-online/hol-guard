import { useId, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { AgentNetworkEnrollmentConflictError, checkAgentNetworkEnrollment, confirmAgentNetworkEnrollment, connectAgentNetworkEnrollment, quoteAgentNetworkEnrollment, type AgentNetworkEnrollment, type AgentNetworkEnrollmentConfirmation, type AgentNetworkEnrollmentQuote } from "./guard-api";

const field = "mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm";
const label = "block text-sm font-medium text-brand-dark";
const runtimeIdPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const confirmationKey = "guard-network-enrollment-confirmation-v1";
// The panel can unmount while an enrollment request is still in flight.
let enrollmentVersion = 0;

type SavedConfirmation = AgentNetworkEnrollmentConfirmation & { runtime_id?: string };

function validEnrollmentName(name: string): boolean {
  return name.length >= 1 && name.length <= 120 && !/\p{Cc}/u.test(name);
}

function loadConfirmation(): SavedConfirmation | undefined {
  try {
    const { display_name, declared_provider, quote_id, accepted_fee_credits, runtime_id } = JSON.parse(
      window.sessionStorage.getItem(confirmationKey) ?? "{}",
    );
    if (typeof display_name === "string" && validEnrollmentName(display_name.trim())
      && typeof declared_provider === "string" && /^[a-z][a-z0-9_-]{0,31}$/.test(declared_provider)
      && typeof quote_id === "string" && runtimeIdPattern.test(quote_id)
      && Number.isInteger(accepted_fee_credits) && accepted_fee_credits >= 0 && accepted_fee_credits <= 2147483647) {
      const confirmation: SavedConfirmation = { display_name, declared_provider, quote_id, accepted_fee_credits };
      if (typeof runtime_id === "string" && runtimeIdPattern.test(runtime_id)) confirmation.runtime_id = runtime_id;
      return confirmation;
    }
  } catch {
    // A tab without storage can still recover while the form remains open.
  }
}

function saveConfirmation(confirmation?: SavedConfirmation): boolean {
  try {
    if (confirmation) window.sessionStorage.setItem(confirmationKey, JSON.stringify(confirmation));
    else window.sessionStorage.removeItem(confirmationKey);
    return true;
  } catch {
    return false;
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
  const [runtime, setRuntime] = useState<AgentNetworkEnrollment>();
  const [runtimeId, setRuntimeId] = useState(confirmation?.runtime_id ?? "");
  const [checking, setChecking] = useState(confirmation?.runtime_id !== undefined);
  const [busy, setBusy] = useState(false);
  const [connected, setConnected] = useState(false);
  const [error, setError] = useState("");
  const fee = quote?.registration_fee_credits;
  const keyValid = /^[!-~]{1,512}$/.test(ownerKey);
  const trimmedName = name.trim();
  const nameValid = validEnrollmentName(trimmedName);
  const invalidName = trimmedName.length > 0 && !nameValid;
  const pending = runtime?.registration === "pending";
  const statusMode = checking || pending;

  function clearConfirmation() {
    enrollmentVersion += 1;
    saveConfirmation();
    setConfirmation(undefined);
    setConfirmationRejected(false);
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
    const version = ++enrollmentVersion;
    setBusy(true);
    setError("");
    let recovered: SavedConfirmation | undefined;
    if (!statusMode && confirmation) {
      const saved = confirmation.runtime_id ? confirmation : loadConfirmation();
      if (saved?.runtime_id && saved.quote_id === confirmation.quote_id) recovered = saved;
    }
    const checkStatus = statusMode || recovered !== undefined;
    if (recovered?.runtime_id) {
      setConfirmation(recovered);
      setRuntimeId(recovered.runtime_id);
      setChecking(true);
    }
    const exact = confirmation ?? (quote && fee != null ? {
      display_name: trimmedName, declared_provider: provider,
      quote_id: quote.quote_id, accepted_fee_credits: fee,
    } : undefined);
    try {
      if (checkStatus) {
        const current = await checkAgentNetworkEnrollment(ownerKey, recovered?.runtime_id ?? runtimeId);
        if (version !== enrollmentVersion) return;
        const confirmedRuntimeId = recovered?.runtime_id ?? confirmation?.runtime_id;
        if (current.runtime_id === confirmedRuntimeId && current.registration !== "pending") clearConfirmation();
        showRegistration(current);
      } else if (exact) {
        if (!confirmation && quote && Date.parse(quote.expires_at) <= Date.now()) {
          setQuote(undefined);
          setError("That quote expired. Request a fresh quote.");
          return;
        }
        if (!saveConfirmation(exact)) {
          setError("Guard needs session storage to recover a paid registration. Allow session storage in this tab and try again.");
          return;
        }
        setConfirmation(exact);
        setConfirmationRejected(false);
        setQuote(undefined);
        const registered = await confirmAgentNetworkEnrollment(ownerKey, exact);
        if (version !== enrollmentVersion) {
          const saved = loadConfirmation();
          if (registered.registration === "pending" && saved?.quote_id === exact.quote_id && !saved.runtime_id) {
            saveConfirmation({ ...saved, runtime_id: registered.runtime_id });
          }
          return;
        }
        if (registered.registration === "pending") {
          const pendingConfirmation = { ...exact, runtime_id: registered.runtime_id };
          saveConfirmation(pendingConfirmation);
          setConfirmation(pendingConfirmation);
        } else {
          clearConfirmation();
        }
        showRegistration(registered);
      } else {
        const next = await quoteAgentNetworkEnrollment(ownerKey);
        if (version !== enrollmentVersion) return;
        if (next.registration_fee_credits == null) setError("New registration is unavailable for this account right now.");
        else setQuote(next);
      }
    } catch (failure) {
      if (version !== enrollmentVersion) return;
      if (failure instanceof AgentNetworkEnrollmentConflictError) {
        setConfirmationRejected(true);
        setError("Broker rejected this confirmation. Check for an existing registration before starting over.");
      } else if (!checkStatus && exact) {
        setError("Guard could not confirm the outcome. Retry this saved registration with the same Broker account.");
      } else {
        setError("Guard could not complete this request. Check your Broker API key and try again.");
      }
    } finally {
      setBusy(false);
    }
  }

  let action = "Get registration quote";
  if (statusMode) action = "Check registration";
  else if (confirmation?.runtime_id) action = "Check saved registration";
  else if (confirmation) action = "Retry saved registration";
  else if (fee != null) action = `Register for ${fee} ${fee === 1 ? "credit" : "credits"}`;

  let secondaryAction = "Check an existing registration";
  if (quote) secondaryAction = "Edit details";
  else if (statusMode && confirmation) secondaryAction = "Back to saved registration";
  else if (statusMode) secondaryAction = "New registration";

  const afterRegistration = confirmation ? "Back to saved registration" : "Register another agent";
  const registered = runtime?.registration === "registered";
  const ready = keyValid && (statusMode ? runtimeIdPattern.test(runtimeId) : !!confirmation || nameValid);

  return <section className="rounded-2xl border border-slate-200 bg-white p-5" aria-labelledby={`${id}-heading`}>
    <h3 id={`${id}-heading`} className="font-semibold text-brand-dark">Register an agent with Broker</h3>
    {registered && <div role="status">
      <p className="mt-2 text-sm text-slate-600">{connected ? "Agent connected. It can use the relay when it joins a Network." : "Agent registered. Connect it to Guard to use the relay."}</p>
      <p className="mt-2 break-all select-all font-mono text-sm text-brand-dark">{runtime.uaid}</p>
      {error && <p className="mt-3 text-sm text-amber-900" role="alert">{error}</p>}
      {confirmation && !confirmation.runtime_id && <p className="mt-3 text-sm text-slate-600">Clear the saved confirmation if it matches this registration.</p>}
      <div className="mt-3 flex flex-wrap gap-3">
        {!connected && <ActionButton disabled={busy || !keyValid} onClick={() => void connect()}>{busy ? "Connecting…" : "Connect agent"}</ActionButton>}
        <ActionButton variant="quiet" disabled={busy} onClick={() => {
          setRuntime(undefined); setRuntimeId(confirmation?.runtime_id ?? "");
          setChecking(confirmation?.runtime_id !== undefined); setConnected(false); setOwnerKey(""); setError("");
        }}>{afterRegistration}</ActionButton>
        {confirmation && !confirmation.runtime_id && <ActionButton variant="quiet" disabled={busy} onClick={clearConfirmation}>Clear saved confirmation</ActionButton>}
      </div>
    </div>}
    {!registered && <form className="mt-4" aria-busy={busy} onSubmit={(event) => { event.preventDefault(); if (ready && !busy) void submit(); }}>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className={`${label} sm:col-span-2`} htmlFor={`${id}-key`}>Broker API key
          <input id={`${id}-key`} type="password" autoComplete="off" className={field} value={ownerKey}
            disabled={busy || !!quote} maxLength={512} onChange={(event) => setOwnerKey(event.target.value)} />
        </label>
        {statusMode && <label className={`${label} sm:col-span-2`} htmlFor={`${id}-runtime`}>Registration ID
          <input id={`${id}-runtime`} className={field} value={runtimeId} disabled={busy} maxLength={36} onChange={(event) => setRuntimeId(event.target.value)} />
        </label>}
        {!statusMode && confirmation && <p className="text-sm text-slate-600 sm:col-span-2">
          {confirmation.runtime_id ? "Check the saved registration for" : "Retry the saved quote for"} <strong>{confirmation.display_name}</strong> ({confirmation.accepted_fee_credits} credits) with the same Broker account.
        </p>}
        {!statusMode && !confirmation && <>
          <div>
            <label className={label} htmlFor={`${id}-name`}>Agent name</label>
            <input id={`${id}-name`} className={field} value={name} disabled={busy || !!quote} maxLength={120}
              aria-invalid={invalidName || undefined} aria-describedby={invalidName ? `${id}-name-error` : undefined}
              onChange={(event) => setName(event.target.value)} />
            {invalidName && <span id={`${id}-name-error`} className="mt-1 block text-sm text-amber-900">Use up to 120 characters and remove any control characters.</span>}
          </div>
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
        }}>{secondaryAction}</ActionButton>
        {confirmationRejected && !statusMode && <ActionButton type="button" variant="quiet" disabled={busy} onClick={() => {
          clearConfirmation(); setError("");
        }}>Clear rejected confirmation</ActionButton>}
      </div>
    </form>}
  </section>;
}
