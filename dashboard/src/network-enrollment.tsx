import { useEffect, useId, useRef, useState } from "react";
import { ConnectGuardCloudButton } from "./connect-guard-cloud-button";
import { readSwarm } from "./swarm/api";
import { NetworkConsentRequired, NetworkSelectionChanged, recoverNetworkIntent, type AgentNetworkLocalStatus } from "./guard-api";
import { ActionButton } from "./approval-center-primitives";
import { AgentNetworkEnrollmentConflictError, checkAgentNetworkEnrollment, confirmAgentNetworkEnrollment, connectAgentNetworkEnrollment, quoteAgentNetworkEnrollment, type AgentNetworkEnrollment, type AgentNetworkEnrollmentConfirmation, type AgentNetworkEnrollmentQuote } from "./guard-api";

const field = "mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm";
const label = "block text-sm font-medium text-brand-dark";
const runtimeIdPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const confirmationKey = "guard-network-enrollment-confirmation-v2";
// The panel can unmount while an enrollment request is still in flight.
let enrollmentVersion = 0;

type SavedConfirmation = AgentNetworkEnrollmentConfirmation & { runtime_id?: string };

function validEnrollmentName(name: string): boolean {
  return name.length >= 1 && name.length <= 120 && !/\p{Cc}/u.test(name);
}

function loadConfirmation(): SavedConfirmation | undefined {
  try {
    const { intent_id, display_name, declared_provider, quote_id, accepted_fee_credits, runtime_id } = JSON.parse(
      window.sessionStorage.getItem(confirmationKey) ?? "{}",
    );
    if (typeof intent_id === "string" && /^[a-f0-9]{64}$/.test(intent_id)
      && typeof display_name === "string" && validEnrollmentName(display_name.trim())
      && typeof declared_provider === "string" && /^[a-z][a-z0-9_-]{0,31}$/.test(declared_provider)
      && typeof quote_id === "string" && runtimeIdPattern.test(quote_id)
      && Number.isInteger(accepted_fee_credits) && accepted_fee_credits >= 0 && accepted_fee_credits <= 2147483647) {
      const confirmation: SavedConfirmation = { intent_id, display_name, declared_provider, quote_id, accepted_fee_credits };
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

export function NetworkEnrollmentPanel({ status }: { status?: AgentNetworkLocalStatus }) {
  if (status?.enrollment_auth !== "cloud_dpop_v1") return <p role="status">Update Guard to register agents with Guard Cloud.</p>;
  return <Enrollment networks={status.local_networks ?? []} />;
}

function Enrollment({ networks }: { networks: NonNullable<AgentNetworkLocalStatus["local_networks"]> }) {
  const id = useId();
  const [agents, setAgents] = useState<{ ref: string; label: string }[]>([]);
  const [agent, setAgent] = useState("");
  const [network, setNetwork] = useState("");
  const [name, setName] = useState("");
  const [quote, setQuote] = useState<AgentNetworkEnrollmentQuote>();
  const [saved, setSaved] = useState<SavedConfirmation>();
  const [runtime, setRuntime] = useState<AgentNetworkEnrollment>();
  const [connected, setConnected] = useState(false);
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);
  const [checking, setChecking] = useState(true);
  const [needsConsent, setNeedsConsent] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const [error, setError] = useState("");
  const [locked, setLocked] = useState(false);
  const fee = quote?.registration_fee_credits;
  const invalidName = !!name.trim() && !validEnrollmentName(name.trim());
  const validTarget = networks.some(n => n.network_id === network) && agents.some(a => a.ref === agent);

  function failure(reason: unknown, uncertain = false) {
    if (reason instanceof NetworkConsentRequired) {
      setNeedsConsent(true);
      setError("Choose Networks when you connect Guard Cloud. You’ll confirm any fee separately.");
    } else if (reason instanceof NetworkSelectionChanged) {
      setError("Check your Cloud workspace and the selected agent. Guard could not verify this registration.");
    } else if (reason instanceof AgentNetworkEnrollmentConflictError) {
      setError("Broker rejected this confirmation. Check the saved registration before starting over.");
    } else {
      setError(uncertain ? "Guard could not confirm the outcome. Retry this saved registration to check it safely."
        : "Guard could not complete this request. Try again.");
    }
  }

  useEffect(() => {
    const controller = new AbortController();
    const version = ++enrollmentVersion;
    const current = () => version === enrollmentVersion && !controller.signal.aborted;
    setChecking(true);
    setError("");
    setLocked(false);
    setSaved(undefined);
    setQuote(undefined);
    setBusy(false);
    submitting.current = false;
    const previous = loadConfirmation();
    async function load() {
      if (previous) {
        const verified = await recoverNetworkIntent(previous.intent_id, previous.quote_id);
        if (!current()) return;
        if (typeof verified.confirmed !== "boolean"
          || (verified.runtime_id !== null && !runtimeIdPattern.test(verified.runtime_id))
          || (previous.runtime_id && verified.runtime_id !== previous.runtime_id)) throw new NetworkSelectionChanged();
        if (!verified.confirmed && verified.runtime_id === null && verified.expired === true) {
          if (loadConfirmation()?.intent_id !== previous.intent_id || !saveConfirmation()) throw new NetworkSelectionChanged();
          setError("That quote expired before Guard confirmed it. Request a fresh quote.");
        } else {
          const receipt = verified.runtime_id ? { ...previous, runtime_id: verified.runtime_id } : previous;
          setRuntime(current => current?.runtime_id === receipt.runtime_id ? current : undefined);
          setSaved(receipt);
          if (verified.runtime_id) saveConfirmation(receipt);
          return;
        }
      }
      setRuntime(undefined);
      const snapshot = await readSwarm(controller.signal);
      if (!current()) return;
      setAgents(snapshot.agents.flatMap(a => a.origin === "managed" && a.agent_ref && /^sha256:[a-f0-9]{64}$/.test(a.agent_ref)
        ? [{ ref: a.agent_ref, label: a.label + " · " + a.harness + " · " + a.id }] : []));
    }
    void load().catch(reason => {
      if (current()) { setRuntime(undefined); setLocked(true); failure(reason); }
    }).finally(() => { if (current()) setChecking(false); });
    return () => { controller.abort(); enrollmentVersion++; };
  }, [refresh]);

  useEffect(() => {
    if (!saved || connected) return;
    const recheck = () => {
      if (submitting.current) return;
      setChecking(true);
      setRefresh(value => value + 1);
    };
    window.addEventListener("focus", recheck);
    return () => window.removeEventListener("focus", recheck);
  }, [saved, connected]);

  function reload() {
    setChecking(true);
    setConnected(false);
    setNeedsConsent(false);
    setRefresh(value => value + 1);
  }

  async function submit() {
    if (submitting.current) return;
    submitting.current = true;
    const version = ++enrollmentVersion;
    setBusy(true);
    setError("");
    try {
      if (runtime?.registration === "registered" && saved) {
        const paired = await connectAgentNetworkEnrollment(saved.intent_id, runtime.runtime_id);
        if (version !== enrollmentVersion) return;
        if (!runtime.uaid || paired.relay_uaid !== runtime.uaid) throw new NetworkSelectionChanged();
        saveConfirmation();
        setConnected(true);
        return;
      }
      if (!saved && !quote) {
        const next = await quoteAgentNetworkEnrollment(agent, network);
        if (version !== enrollmentVersion) return;
        if (!/^[a-f0-9]{64}$/.test(next.intent_id) || !runtimeIdPattern.test(next.quote_id)
          || !Number.isSafeInteger(next.registration_fee_credits) || (next.registration_fee_credits ?? -1) < 0
          || !Number.isFinite(Date.parse(next.expires_at))) throw new Error();
        setQuote(next);
        return;
      }
      if (!saved && quote && Date.parse(quote.expires_at) <= Date.now()) {
        setQuote(undefined);
        setError("That quote expired. Request a fresh quote.");
        return;
      }
      const receipt = saved ?? (quote && fee != null ? {
        intent_id: quote.intent_id, display_name: name.trim(), declared_provider: "other",
        quote_id: quote.quote_id, accepted_fee_credits: fee,
      } : undefined);
      if (!receipt) return;
      const latest = loadConfirmation();
      if (latest && latest.intent_id !== receipt.intent_id) throw new NetworkSelectionChanged();
      const known = receipt.runtime_id ?? latest?.runtime_id;
      if (!known && !saveConfirmation(receipt)) {
        setError("Guard needs session storage to recover a paid registration. Allow session storage in this tab and try again.");
        return;
      }
      setSaved(receipt);
      setQuote(undefined);
      const result = known ? await checkAgentNetworkEnrollment(receipt.intent_id, known)
        : await confirmAgentNetworkEnrollment(receipt);
      if (version !== enrollmentVersion) return;
      if (!runtimeIdPattern.test(result.runtime_id) || (known && known !== result.runtime_id)) throw new NetworkSelectionChanged();
      const updated = { ...receipt, runtime_id: result.runtime_id };
      setSaved(updated);
      saveConfirmation(updated);
      setRuntime(result);
    } catch (reason) {
      if (version !== enrollmentVersion) return;
      if (reason instanceof NetworkSelectionChanged || reason instanceof NetworkConsentRequired) {
        setSaved(undefined); setRuntime(undefined); setQuote(undefined);
        setLocked(true);
      }
      failure(reason, !!(saved || quote) && !saved?.runtime_id);
    } finally {
      if (version === enrollmentVersion) {
        submitting.current = false;
        setBusy(false);
      }
    }
  }

  const registered = runtime?.registration === "registered";
  const failed = runtime?.registration === "failed";
  function actionLabel() {
    if (busy) return "Working…";
    if (registered) return "Connect agent";
    if (saved?.runtime_id) return "Check registration";
    if (saved) return "Retry saved registration";
    if (fee != null) return `Register for ${fee} ${fee === 1 ? "credit" : "credits"}`;
    return "Get registration quote";
  }
  function primaryAction() {
    if (needsConsent) return <ConnectGuardCloudButton networkEnrollment label="Continue with Guard Cloud" onConnected={reload} />;
    if (connected || failed) return <ActionButton key="reset" type="button" onClick={() => { saveConfirmation(); setName(""); setAgent(""); setNetwork(""); reload(); }}>
      {failed ? "Clear saved confirmation" : "Register another agent"}</ActionButton>;
    if (locked) return null;
    return <ActionButton key="submit" type="submit" disabled={busy || (!saved && (!validTarget || !validEnrollmentName(name.trim())))}>{actionLabel()}</ActionButton>;
  }
  function secondaryLabel() {
    if (quote) return "Edit details";
    if (saved || locked) return "Check saved registration";
    return "Refresh agents";
  }
  return <section className="rounded-2xl border border-slate-200 bg-white p-5" aria-labelledby={id}>
    <h3 id={id} className="font-semibold text-brand-dark">Register an agent with Broker</h3>
    {checking ? <p role="status">Checking this device…</p> : <form className="mt-3 space-y-3 text-sm" aria-busy={busy}
      onSubmit={event => { event.preventDefault(); if (!busy && !locked && !connected && !failed && (saved || (validTarget && validEnrollmentName(name.trim())))) void submit(); }}>
      {!saved && !locked && <>
        <p>Choose a managed Swarm agent and its Network. Guard Cloud checks your account before showing the fee.</p>
        {!agents.length && <p role="status">Start an agent in This device, then refresh this list.</p>}
        {!networks.length && <p role="status">Create or join a Network to continue.</p>}
        <fieldset disabled={busy || !!quote} className="grid gap-3 sm:grid-cols-2">
          <label className={label}>Managed agent<select className={field} value={agent} onChange={e => setAgent(e.target.value)}>
            <option value="">Choose an agent</option>{agents.map(a => <option key={a.ref} value={a.ref}>{a.label}</option>)}
          </select></label>
          <label className={label}>Network for registration<select className={field} value={network} onChange={e => setNetwork(e.target.value)}>
            <option value="">Choose a Network</option>{networks.map(n => <option key={n.network_id} value={n.network_id}>{n.display_name} · {n.network_id}</option>)}
          </select></label>
          <label className={label}>Agent name<input className={field} maxLength={120} value={name} onChange={e => setName(e.target.value)}
            aria-invalid={invalidName || undefined} aria-describedby={invalidName ? id+"-error" : undefined} /></label>
          {invalidName && <p id={id+"-error"}>Use up to 120 characters and remove any control characters.</p>}
        </fieldset>
        {quote && <p role="status">Registration costs {fee} credits. Joining the Network is a separate step.</p>}
      </>}
      {saved && !connected && <p><strong>{saved.display_name}</strong> · {saved.accepted_fee_credits} credits</p>}
      {saved?.runtime_id && !registered && <label className={label}>Registration ID<input className={field} readOnly value={saved.runtime_id} /></label>}
      {runtime?.registration === "pending" && <p role="status">{runtime.awaiting_credits ? "Add credits to your Broker account. Registration will resume when the balance covers the quote." : "Registration is pending."}</p>}
      {registered && <div role="status"><p>{connected ? "Agent connected. It can use the relay when it joins a Network." : "Agent registered. Connect it to Guard to use the relay."}</p>
        <p className="break-all select-all font-mono">{runtime.uaid}</p></div>}
      {failed && <p role="status">Registration failed. You can clear this receipt and request a new quote.</p>}
      {error && <p role="alert" className="text-amber-900">{error}</p>}
      <div className="flex flex-wrap gap-3">
        {primaryAction()}
        {!connected && !needsConsent && !failed && <ActionButton type="button" variant="quiet" disabled={busy} onClick={() => quote ? setQuote(undefined) : reload()}>
          {secondaryLabel()}</ActionButton>}
      </div>
    </form>}
  </section>;
}
