import { useEffect, useId, useRef, useState } from "react";
import { ConnectGuardCloudButton } from "./connect-guard-cloud-button";
import { enrollmentRef, readSwarm } from "./swarm/api";
import { listOwnedAgents, type OwnedPage } from "./network-enrollment-api";
import type { AgentNetworkLocalStatus } from "./guard-api";
import { checkEarlierEnrollment, NetworkAlphaAccessRequired, NetworkConsentRequired, NetworkQuoteUnspent, NetworkRunEnded, NetworkSelectionChanged, recoverNetworkIntent, linkNetworkIdentity } from "./network-enrollment-api";
import { ActionButton } from "./approval-center-primitives";
import { AgentNetworkEnrollmentConflictError, checkAgentNetworkEnrollment, confirmAgentNetworkEnrollment, connectAgentNetworkEnrollment, quoteAgentNetworkEnrollment, type AgentNetworkEnrollment, type AgentNetworkEnrollmentConfirmation, type AgentNetworkEnrollmentQuote } from "./network-enrollment-api";

const field = "mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm";
const label = "block text-sm font-medium text-brand-dark";
const runtimeIdPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const confirmationKey = "guard-network-enrollment-confirmation-v2";
const parkedKey = confirmationKey + "-parked";

function olderReference() {
  try {
    const receipt = JSON.parse(sessionStorage.getItem("guard-network-enrollment-confirmation-v1") ?? "{}");
    if (typeof receipt.runtime_id === "string" && runtimeIdPattern.test(receipt.runtime_id)) return { runtime: receipt.runtime_id };
    if (typeof receipt.quote_id === "string" && runtimeIdPattern.test(receipt.quote_id)) return { quote: receipt.quote_id };
  } catch { /* A damaged receipt must never trigger a purchase. */ }
}

function EarlierReceipt() {
  const [legacy] = useState(olderReference);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const generation = useRef(0);
  useEffect(() => {
    const clear = () => { generation.current++; setMessage(""); setBusy(false); };
    window.addEventListener("blur", clear);
    return () => { generation.current++; window.removeEventListener("blur", clear); };
  }, []);
  if (!legacy) return null;
  async function check(id: string) {
    const current = ++generation.current;
    setBusy(true);
    setMessage("");
    try {
      const result = await checkEarlierEnrollment(id);
      if (current !== generation.current) return;
      if (result.runtime_id !== id || !["pending", "registered", "failed"].includes(result.registration)) throw new Error();
      setMessage("Earlier registration is " + result.registration + ".");
    } catch {
      if (current === generation.current) setMessage("Could not verify this receipt. Connect the original owner’s Cloud account and try again.");
    } finally {
      if (current === generation.current) setBusy(false);
    }
  }
  const runtime = legacy.runtime;
  return <details className="mt-3 text-sm"><summary>Earlier registration saved on this device</summary>
    <p>Check this reference with the original Broker account before paying again.</p>
    <code className="break-all">{runtime ? "Registration ID " + runtime : "Quote ID " + legacy.quote}</code>
    {runtime && <ActionButton type="button" variant="quiet" disabled={busy} onClick={() => void check(runtime)}>Check earlier registration</ActionButton>}
    {message && <p role="status">{message}</p>}
  </details>;
}

function receiptSlot(other = false) {
  const swapped = sessionStorage.getItem(confirmationKey + "-slot") === "second";
  return swapped !== other ? parkedKey : confirmationKey;
}

function switchReceipt() {
  try {
    // One atomic pointer change. Neither receipt is copied or overwritten.
    sessionStorage.setItem(confirmationKey + "-slot", receiptSlot() === confirmationKey ? "second" : "first");
    return true;
  } catch {
    return false;
  }
}

async function managedAgents(signal?: AbortSignal) {
  const snapshot = await readSwarm(signal);
  return snapshot.agents.flatMap(a => {
    const ref = enrollmentRef(a);
    const provider = ["openclaw", "grok", "dot", "muse", "api"].includes(a.harness) ? a.harness : "other";
    const duplicate = snapshot.agents.some(other => other !== a && enrollmentRef(other)
      && a.label === other.label && a.harness === other.harness);
    return ref ? [{ ref, provider, label: a.label + " · " + a.harness + (duplicate ? " · " + a.id : "") }] : [];
  });
}
// The panel can unmount while an enrollment request is still in flight.
let enrollmentVersion = 0;

type SavedConfirmation = AgentNetworkEnrollmentConfirmation & { runtime_id?: string };

function validEnrollmentName(name: string): boolean {
  return name.length >= 1 && name.length <= 120 && !/\p{Cc}/u.test(name);
}

function loadConfirmation(): SavedConfirmation | undefined {
  try {
    const { intent_id, display_name, declared_provider, quote_id, accepted_fee_credits, runtime_id } = JSON.parse(
      window.sessionStorage.getItem(receiptSlot()) ?? "{}",
    );
    if (typeof intent_id === "string" && /^[a-f0-9]{64}$/.test(intent_id)
      && typeof display_name === "string" && validEnrollmentName(display_name.trim())
      && typeof declared_provider === "string" && /^[a-z][a-z0-9_-]{0,31}$/.test(declared_provider)
      && ((typeof quote_id === "string" && runtimeIdPattern.test(quote_id))
        || (quote_id === null && accepted_fee_credits === 0))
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
    if (confirmation) window.sessionStorage.setItem(receiptSlot(), JSON.stringify(confirmation));
    else window.sessionStorage.removeItem(receiptSlot());
    return true;
  } catch {
    return false;
  }
}

export function NetworkEnrollmentPanel({ status, initialAgent, scope, openSwarm }: { scope?: string; initialAgent?: string; status?: AgentNetworkLocalStatus; openSwarm?: () => void }) {
  if (status?.enrollment_auth !== "cloud_dpop_v1") return <p role="status">Update Guard to register agents with Guard Cloud.</p>;
  return <Enrollment key={scope} scope={scope} initialAgent={initialAgent} networks={status.local_networks ?? []} openSwarm={openSwarm} />;
}

function Enrollment({ networks, initialAgent, scope, openSwarm }: { scope?: string; initialAgent?: string; networks: NonNullable<AgentNetworkLocalStatus["local_networks"]>; openSwarm?: () => void }) {
  const id = useId();
  useEffect(() => {
    if (initialAgent) document.getElementById(id)?.focus();
  }, [id, initialAgent]);
  const [agents, setAgents] = useState<Awaited<ReturnType<typeof managedAgents>>>([]);
  const [agent, setAgent] = useState(initialAgent ?? "");
  const [network, setNetwork] = useState(scope ?? (networks.length === 1 ? networks[0].network_id : ""));
  const [name, setName] = useState("");
  const [owned, setOwned] = useState<string>();
  const [page, setPage] = useState<OwnedPage>();
  const [offset, setOffset] = useState(0);
  const [lookupFailed, setLookupFailed] = useState(false);
  const [away, setAway] = useState(false);
  const [quote, setQuote] = useState<AgentNetworkEnrollmentQuote>();
  const [saved, setSaved] = useState<SavedConfirmation>();
  const previewEpoch = useRef(0);
  const fallback = useRef<SavedConfirmation | undefined>(undefined);
  function remember(receipt?: SavedConfirmation) {
    const stored = saveConfirmation(receipt);
    fallback.current = stored ? undefined : receipt;
    if (!stored && receipt) setError("Keep this tab open to finish connecting. Guard could not update session storage.");
    return stored;
  }
  const [runtime, setRuntime] = useState<AgentNetworkEnrollment>();
  const [connected, setConnected] = useState(false);
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);
  const pairing = useRef<"idle" | "sending" | "recheck">("idle");
  const needsPairCheck = () => pairing.current === "recheck";
  const [checking, setChecking] = useState(true);
  const [needsConsent, setNeedsConsent] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const [error, setError] = useState("");
  const [locked, setLocked] = useState(false);
  const [replacement, setReplacement] = useState<string>();
  const [parked, setParked] = useState(false);
  const fee = quote?.registration_fee_credits;
  const invalidName = !!name.trim() && !validEnrollmentName(name.trim());
  const selected = agents.find(a => a.ref === agent);
  const destination = networks.find(n => n.network_id === network);
  const choice = page?.agents.find(item => item.uaid === owned);
  const validTarget = !!destination && !!selected && (owned === undefined || !!choice);
  const link = owned !== undefined && selected ? {
    link_existing_uaid: owned.trim(), display_name: name.trim(), declared_provider: selected.provider,
  } : undefined;

  function failure(reason: unknown, uncertain = false) {
    if (reason instanceof NetworkConsentRequired) {
      setNeedsConsent(true);
      setError("Choose Networks when you connect Guard Cloud. You’ll confirm any fee separately.");
    } else if (reason instanceof NetworkAlphaAccessRequired) {
      setError("This device needs current Networks alpha access. Ask your alpha administrator to renew access for this build, then retry here.");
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
    setReplacement(undefined);
    try { setParked(!!sessionStorage.getItem(receiptSlot(true))); } catch { setParked(false); }
    setSaved(undefined);
    setQuote(undefined);
    setBusy(false);
    submitting.current = false;
    const previous = loadConfirmation() ?? fallback.current;
    async function load() {
      if (previous) {
        const verified = await recoverNetworkIntent(previous.intent_id, previous.quote_id);
        if (!current()) return;
        if (typeof verified.confirmed !== "boolean"
          || (verified.runtime_id !== null && !runtimeIdPattern.test(verified.runtime_id))
          || (previous.runtime_id && verified.runtime_id !== previous.runtime_id)) throw new NetworkSelectionChanged();
        if (verified.connected === true && verified.runtime_id && verified.confirmed) {
          setConnected(true);
          setRuntime(undefined);
          if (!remember()) setError("Connected. Guard could not remove the receipt from this tab.");
          return;
        }
        if (!verified.confirmed && verified.runtime_id === null && (verified.expired || verified.cancelled)) {
          if (loadConfirmation()?.intent_id !== previous.intent_id || !saveConfirmation()) throw new NetworkSelectionChanged();
          setError(previous.quote_id === null ? "The link preview ended. Review the existing identity again to check ownership for free."
            : verified.cancelled ? "The selected run or Network is unavailable. Choose another before requesting a quote."
            : "That quote expired before Guard confirmed it. Request a fresh quote.");
        } else {
          const receipt = verified.runtime_id ? { ...previous, runtime_id: verified.runtime_id } : previous;
          setRuntime(current => current?.runtime_id === receipt.runtime_id ? current : undefined);
          setSaved(receipt);
          if (verified.runtime_id) remember(receipt);
          return;
        }
      }
      setRuntime(undefined);
      const list = await managedAgents(controller.signal);
      if (current()) {
        setAgents(list);
        if (list.length === 1) setAgent(previous => previous || list[0].ref);
      }
    }
    void load().catch(reason => {
      if (current()) { setRuntime(undefined); setLocked(true); failure(reason); }
    }).finally(() => { if (current()) setChecking(false); });
    return () => { controller.abort(); enrollmentVersion++; };
  }, [refresh]);

  const lookingUp = owned !== undefined && !away && !checking && !saved && !locked && !connected && !needsConsent;
  useEffect(() => {
    if (!lookingUp) {
      setPage(undefined);
      return;
    }
    let current = true;
    setPage(undefined);
    setOwned("");
    setLookupFailed(false);
    void listOwnedAgents(offset).then(result => {
      if (current) setPage(result);
    }).catch(reason => {
      if (!current) return;
      setLookupFailed(true);
      if (reason instanceof NetworkConsentRequired || reason instanceof NetworkAlphaAccessRequired) failure(reason);
      else setError("We couldn’t load your registered agents. Nothing was linked or charged. Try again.");
    });
    return () => { current = false; };
  }, [lookingUp, offset, refresh]);

  useEffect(() => {
    if (saved) return;
    const invalidate = () => {
      previewEpoch.current++;
      setQuote(undefined);
      if (owned !== undefined && !submitting.current) {
        setAway(true);
        setOwned("");
        setName("");
      }
    };
    const resume = () => setAway(false);
    window.addEventListener("blur", invalidate);
    window.addEventListener("focus", resume);
    return () => {
      window.removeEventListener("blur", invalidate);
      window.removeEventListener("focus", resume);
    };
  }, [saved, owned]);

  useEffect(() => {
    if (!saved || connected) return;
    const recheck = () => {
      if (pairing.current !== "idle") {
        pairing.current = "recheck";
        setChecking(true);
        return;
      }
      enrollmentVersion++;
      setRuntime(undefined);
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
    if (submitting.current || needsConsent) return;
    submitting.current = true;
    const version = ++enrollmentVersion;
    setBusy(true);
    setError("");
    try {
      if (runtime?.registration === "registered" && saved) {
        if (replacement === "") return;
        pairing.current = "sending";
        const verified = await recoverNetworkIntent(saved.intent_id, saved.quote_id);
        if (version !== enrollmentVersion || needsPairCheck()) return;
        if (!verified.confirmed || verified.runtime_id !== runtime.runtime_id) throw new NetworkSelectionChanged();
        if (!verified.connected) {
          const paired = await connectAgentNetworkEnrollment(saved.intent_id, runtime.runtime_id, replacement);
          if (version !== enrollmentVersion || needsPairCheck()) return;
          if (!runtime.uaid || paired.relay_uaid !== runtime.uaid) throw new NetworkSelectionChanged();
          if (paired.journal_pending) { reload(); return; }
        }
        if (!remember()) setError("Connected. Guard could not remove the receipt from this tab.");
        setRuntime(undefined);
        setSaved(undefined);
        setReplacement(undefined);
        setConnected(true);
        return;
      }
      if (!saved && !quote) {
        const epoch = previewEpoch.current;
        const next = await quoteAgentNetworkEnrollment(agent, network, link);
        if (version !== enrollmentVersion || epoch !== previewEpoch.current) return;
        if (!/^[a-f0-9]{64}$/.test(next.intent_id)
          || (link ? next.quote_id !== null || next.registration_fee_credits !== 0 : !next.quote_id || !runtimeIdPattern.test(next.quote_id))
          || ![next.billing?.account_suffix, next.billing?.workspace_suffix].every(
            value => typeof value === "string" && /^[a-zA-Z0-9_-]{1,8}$/.test(value))
          || !Number.isSafeInteger(next.registration_fee_credits) || (next.registration_fee_credits ?? -1) < 0
          || (next.registration_fee_credits ?? -1) > 2147483647
          || !Number.isFinite(Date.parse(next.expires_at))) throw new Error();
        setQuote(next);
        return;
      }
      if (!saved && quote && Date.parse(quote.expires_at) <= Date.now()) {
        setQuote(undefined);
        setError("That quote expired. Request a fresh quote.");
        return;
      }
      const receipt = saved ?? (quote && fee != null && selected ? {
        intent_id: quote.intent_id, display_name: name.trim(), declared_provider: selected.provider,
        quote_id: quote.quote_id, accepted_fee_credits: fee,
      } : undefined);
      if (!receipt) return;
      const latest = loadConfirmation();
      if (latest && latest.intent_id !== receipt.intent_id) throw new NetworkSelectionChanged();
      if (!saved && receipt.quote_id === null) {
        if (!link || latest) throw new NetworkSelectionChanged();
        if (!saveConfirmation(receipt)) {
          setError("Allow session storage in this tab so Guard can recover the link.");
          return;
        }
        setSaved(receipt);
        setQuote(undefined);
        setOwned(undefined);
        const result = await linkNetworkIdentity(receipt.intent_id, link);
        if (version !== enrollmentVersion) return;
        if (result.intent_id !== receipt.intent_id || result.registration !== "linked"
          || result.uaid !== link.link_existing_uaid || !runtimeIdPattern.test(result.runtime_id)) throw new NetworkSelectionChanged();
        const linked = { ...receipt, runtime_id: result.runtime_id };
        if (!remember(linked)) setError("Linked. Keep this tab open to finish connecting.");
        setSaved(linked);
        setRuntime({ ...result, registration: "registered", awaiting_credits: false });
        return;
      }
      let known = receipt.runtime_id ?? latest?.runtime_id;
      if (saved && !known) {
        const verified = await recoverNetworkIntent(saved.intent_id, saved.quote_id, true);
        if (version !== enrollmentVersion) return;
        if (verified.cancelled || verified.connected || (!verified.confirmed && verified.expired)) {
          reload();
          return;
        }
        if (verified.runtime_id !== null) {
          if (!verified.confirmed || !runtimeIdPattern.test(verified.runtime_id)) throw new NetworkSelectionChanged();
          known = verified.runtime_id;
          const recovered = { ...receipt, runtime_id: known };
          setSaved(recovered);
          remember(recovered);
        } else if (saved.quote_id === null) {
          setError("Guard is waiting for the link receipt. Check again shortly.");
          return;
        }
      }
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
      remember(updated);
      setRuntime(result);
    } catch (reason) {
      if (version !== enrollmentVersion) return;
      if (reason instanceof NetworkQuoteUnspent) {
        reload();
        return;
      }
      if (reason instanceof NetworkRunEnded && runtime?.registration === "registered") {
        const list = await managedAgents().catch(() => []);
        if (version !== enrollmentVersion) return;
        setAgents(list);
        setReplacement("");
        setError("The original run is unavailable. Choose a managed agent to connect to this registration without paying again.");
        return;
      }
      const accessChanged = reason instanceof NetworkSelectionChanged || reason instanceof NetworkConsentRequired || reason instanceof NetworkAlphaAccessRequired;
      if (accessChanged) {
        setSaved(undefined); setRuntime(undefined); setQuote(undefined);
        // Keep a rejected draft visible, but hide unverified receipts.
        setLocked(reason instanceof NetworkSelectionChanged || !!saved || !!quote);
      }
      if (quote?.quote_id === null && !locked && !accessChanged) {
        setError("Guard could not verify the link. Check its status before continuing.");
      } else failure(reason, !!(saved || quote) && !saved?.runtime_id);
    } finally {
      const recheck = needsPairCheck();
      pairing.current = "idle";
      if (version === enrollmentVersion) {
        submitting.current = false;
        setBusy(false);
        if (recheck) reload();
      }
    }
  }

  const registered = runtime?.registration === "registered";
  const failed = runtime?.registration === "failed";
  function actionLabel() {
    if (busy) return "Working…";
    if (registered && replacement !== undefined) return "Connect replacement agent";
    if (registered) return "Connect agent";
    if (saved?.runtime_id) return "Check registration";
    if (saved?.quote_id === null) return "Check link status";
    if (saved) return "Retry saved registration";
    if (link) return quote ? "Link agent for free" : "Review existing identity";
    if (fee != null) return `Register for ${fee} ${fee === 1 ? "credit" : "credits"}`;
    return "Get registration quote";
  }
  function primaryAction() {
    if (needsConsent) return <ConnectGuardCloudButton networkEnrollment label="Continue with Guard Cloud" onConnected={reload} />;
    if (connected || failed) return <ActionButton key="reset" type="button" onClick={() => {
      if (!remember()) return setError("Could not clear the receipt. Check storage permissions for this tab.");
      setName(""); setAgent(""); setNetwork(scope ?? ""); setOwned(undefined); reload();
    }}>
      {failed ? "Clear saved confirmation" : "Register another agent"}</ActionButton>;
    if (locked) return null;
    return <ActionButton key="submit" type="submit" disabled={busy || replacement === "" || (!saved && (!validTarget || !validEnrollmentName(name.trim())))}>{actionLabel()}</ActionButton>;
  }
  function secondaryLabel() {
    if (quote) return "Edit details";
    if (saved || locked) return "Check saved registration";
    return "Refresh agents";
  }
  return <section className="rounded-2xl border border-slate-200 bg-white p-5" aria-labelledby={id}>
    <h3 data-enrollment-title tabIndex={-1} id={id} className="font-semibold text-brand-dark">Register an agent with Broker</h3>
    <EarlierReceipt />
    {checking ? <p role="status">Checking this device…</p> : <form className="mt-3 space-y-3 text-sm" aria-busy={busy}
      onSubmit={event => { event.preventDefault(); if (!busy && !locked && !connected && !failed && (saved || (validTarget && validEnrollmentName(name.trim())))) void submit(); }}>
      {!saved && !locked && !connected && <>
        <p>Choose a running agent and where you want to use it. You’ll review everything before joining.</p>
        {!agents.length && <div className="space-y-2">
          <p role="status">Start an agent in Swarm, then choose Add to Network. Only agents started through Guard can connect here.</p>
          {openSwarm && <ActionButton type="button" variant="quiet" onClick={openSwarm}>Open Swarm</ActionButton>}
        </div>}
        {!networks.length && <p role="status">Create or join a Network to continue.</p>}
        <fieldset disabled={busy || !!quote || needsConsent} className="grid min-w-0 gap-3 sm:grid-cols-2">
          {agent && !agents.some(a => a.ref === agent) && <p role="status">That run is no longer available. Choose another managed agent.</p>}
          <label className={label}>Managed agent<select className={field} value={agents.some(a => a.ref === agent) ? agent : ""} onChange={e => setAgent(e.target.value)}>
            <option value="">Choose an agent</option>{agents.map(a => <option key={a.ref} value={a.ref}>{a.label}</option>)}
          </select></label>
          <label className={label}>Network for registration<select disabled={!!scope} className={field} value={destination ? network : ""} onChange={e => setNetwork(e.target.value)}>
            <option value="">Choose a Network</option>{networks.map(n => <option key={n.network_id} value={n.network_id}>{n.display_name}{networks.some(other => other !== n && other.display_name === n.display_name) && " · " + n.network_id}</option>)}
          </select></label>
          <fieldset className="grid min-w-0 gap-2 sm:col-span-2 sm:grid-cols-2">
            <legend className="mb-1 font-medium">Is this agent already registered?</legend>
            {[true, false].map(existing => <label key={String(existing)} className="flex cursor-pointer items-start gap-2 rounded-xl border p-3 has-[:checked]:border-brand-dark has-[:checked]:bg-slate-50">
              <input type="radio" name={id} className="mt-1" checked={existing === (owned !== undefined)}
                onChange={() => { setOwned(existing ? "" : undefined); setPage(undefined); setName(""); setOffset(0); setError(""); }} />
              <span><strong>{existing ? "Link an existing agent" : "Register a new agent"}</strong>
                <span className="block text-xs">{existing ? "Free · Choose from Guard Cloud" : "Review the price before paying"}</span></span>
            </label>)}
          </fieldset>
          {owned !== undefined && <div className="min-w-0 space-y-2 sm:col-span-2">
            {!page && !lookupFailed && <p role="status">Finding your registered agents…</p>}
            {page && (page.agents.length ? <label className={label}>Registered agent
              <select className={field} value={owned} onChange={event => {
                const value = event.target.value;
                setOwned(value);
                setName(page.agents.find(item => item.uaid === value)?.name ?? "");
              }}>
                <option value="">Choose from your account</option>
                {page.agents.map(({ name, uaid }, index) => <option key={uaid} value={uaid}>
                  {name || "Registered agent"}{(!name || page.agents.some(item => item.name === name && item.uaid !== uaid)) && " · " + (offset + index + 1) + " · …" + uaid.slice(-8)}
                </option>)}
              </select></label> : <p role="status">{offset || page.more ? "No available agents on this page." : "No registered agents found. Check your Guard Cloud account or choose Register a new agent."}</p>)}
            {page && [offset > 0 && -20, page.more && 20].map(step => step && <ActionButton key={step} type="button" variant="quiet"
              onClick={() => { setPage(undefined); setOwned(""); setName(""); setOffset(offset + step); }}>{step < 0 ? "Previous agents" : "More agents"}</ActionButton>)}
          </div>}
          {(owned === undefined || choice) && <label className={label + " sm:col-span-2"}>Agent name<input className={field} maxLength={120} value={name} onChange={e => setName(e.target.value)}
            aria-invalid={invalidName || undefined} aria-describedby={invalidName ? id+"-error" : undefined} /></label>}
          {invalidName && <p id={id+"-error"}>Use up to 120 characters and remove any control characters.</p>}
        </fieldset>
        {quote && selected && destination && <div role="status" className="space-y-1 break-words rounded-lg bg-slate-50 p-3">
          <p><strong>{link ? "" : "Bill "}Guard Cloud account …{quote.billing.account_suffix}</strong> · Workspace …{quote.billing.workspace_suffix}</p>
          <p>{fee} {fee === 1 ? "credit" : "credits"} · {link ? "Preview" : "Quote"} expires <time dateTime={quote.expires_at}>{new Date(quote.expires_at).toLocaleString()}</time></p>
          <p>{link ? "Broker will verify ownership of the selected agent and receive" : "Broker will publish"} “{name.trim()}” with provider “{selected.provider}”. Task text, local paths and run history stay on this device.</p>
          {choice && <details><summary>Registration details</summary>{choice.uaid}</details>}
          <p>Joining {destination.display_name} requires a separate confirmation. The agent’s provider may see messages you send to that agent.</p>
        </div>}
      </>}
      {saved && !connected && <p><strong>{saved.display_name}</strong> · {saved.accepted_fee_credits} credits</p>}
      {saved?.runtime_id && !registered && <label className={label}>Registration ID<input className={field} readOnly value={saved.runtime_id} /></label>}
      {runtime?.registration === "pending" && <p role="status">{runtime.awaiting_credits ? "Add credits to your Broker account. Registration will resume when the balance covers the quote." : "Registration is pending."}</p>}
      {(registered || connected) && <div role="status"><p>{connected ? "Agent connected. It can use the relay when it joins a Network." : "Agent registered. Connect it to Guard to use the relay."}</p>
        {runtime?.uaid && <p className="break-all select-all font-mono">{runtime.uaid}</p>}</div>}
      {replacement !== undefined && !connected && <label className={label}>Replacement agent
        <select className={field} disabled={busy} value={replacement} onChange={e => setReplacement(e.target.value)}>
          <option value="">Choose a managed agent</option>
          {agents.map(a => <option key={a.ref} value={a.ref}>{a.label}</option>)}
        </select></label>}
      {failed && <p role="status">Registration failed. You can clear this receipt and request a new quote.</p>}
      {locked && !parked && loadConfirmation() && <div><p>Setting this receipt aside keeps it in this tab. It won’t cancel a charge.</p>
        <ActionButton type="button" variant="quiet" onClick={() => {
          if (!switchReceipt()) return setError("Could not set aside this receipt.");
          fallback.current = undefined;
          setName(""); setAgent(""); setNetwork(scope ?? ""); setOwned(undefined); reload();
        }}>Set aside receipt</ActionButton></div>}
      {parked && !saved && !quote && <ActionButton type="button" variant="quiet" disabled={busy} onClick={() => {
        if (!switchReceipt()) return setError("Could not restore this receipt.");
        fallback.current = undefined;
        setName(""); setAgent(""); setNetwork(scope ?? ""); setOwned(undefined);
        reload();
      }}>Check earlier receipt</ActionButton>}
      {error && <p role="alert" className="text-amber-900">{error}</p>}
      <div className="flex flex-wrap gap-3">
        {primaryAction()}
        {needsConsent && !locked && <ActionButton type="button" variant="quiet" onClick={reload}>
          Back to agent selection
        </ActionButton>}
        {!connected && !needsConsent && !failed && <ActionButton type="button" variant="quiet" disabled={busy} onClick={() => quote ? setQuote(undefined) : reload()}>
          {secondaryLabel()}</ActionButton>}
      </div>
    </form>}
  </section>;
}
