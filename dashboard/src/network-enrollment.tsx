import { Suspense, useEffect, useId, useRef, useState } from "react";
import { lazyWorkspace } from "./lazy-workspace";
import { ConnectGuardCloudButton } from "./connect-guard-cloud-button";
import { LocalAgentProjects, type LocalSelection } from "./network-local-agent-projects";
import { NetworkAppChecks, type AppChecks } from "./network-app-checks";
import { field, label, managedAgents, useAgentPicker } from "./network-agent-picker";
import type { AgentNetworkLocalStatus } from "./guard-api";
import { NetworkAccessError, NetworkAuthorizationUnavailable, NetworkConsentRequired, NetworkQuoteUnspent, NetworkRunEnded, NetworkSelectionChanged, recoverNetworkIntent, linkNetworkIdentity } from "./network-enrollment-api";
import { ActionButton } from "./approval-center-primitives";
import { useNameSelection, useRegistrationName } from "./network-registration-name";
import { isDeviceRef, networkLabels } from "./network-choice-labels";
import { AgentNetworkEnrollmentConflictError, checkAgentNetworkEnrollment, confirmAgentNetworkEnrollment, connectAgentNetworkEnrollment, quoteAgentNetworkEnrollment, type AgentNetworkEnrollment, type AgentNetworkEnrollmentQuote } from "./network-enrollment-api";
import { EarlierReceipt, loadConfirmation, receiptSlot, runtimeIdPattern, saveConfirmation, switchReceipt, validEnrollmentName, type SavedConfirmation } from "./network-enrollment-receipts";

// The panel can unmount while an enrollment request is still in flight.
let enrollmentVersion = 0;

const LocalTask = lazyWorkspace("swarm-workspace", () => import("./swarm/swarm-workspace").then(m => ({ default: m.LocalTask })),
  () => <p role="alert">The task form couldn’t load. Finish your edits before reloading Guard. <ActionButton onClick={() => window.location.reload()}>Reload Guard</ActionButton></p>);
type EnrollmentProps = { selection?: LocalSelection; scope?: string; initialAgent?: string; suggestion?: string; onNavigate?: (path: string) => void; checks?: AppChecks; provisioned?: boolean; continueLabel?: string; continueMessaging?: () => void; signInFirst?: "required" | "offer" };
export function NetworkEnrollmentPanel({ status, ...props }: EnrollmentProps & { status?: AgentNetworkLocalStatus }) {
  if (status?.enrollment_auth !== "cloud_dpop_v1") return <p role="status">Update Guard to register agents with Guard Cloud.</p>;
  return <Enrollment key={props.scope} {...props} provisioned={status.enrollment_available} networks={status.local_networks ?? []} />;
}

function Enrollment({ selection, networks, initialAgent, scope, suggestion, provisioned, onNavigate, checks, continueLabel, continueMessaging, signInFirst }: EnrollmentProps & { networks: NonNullable<AgentNetworkLocalStatus["local_networks"]> }) {
  const id = useId();
  const [cloudOpen, setCloudOpen] = useState(false);
  useEffect(() => {
    if (continueLabel || cloudOpen || initialAgent !== undefined) document.getElementById(id)?.focus();
  }, [id, initialAgent, cloudOpen, continueLabel]);
  const [local, setAgents] = useState<Awaited<ReturnType<typeof managedAgents>> | null>();
  const sessions = local?.sessions;
  const rosterVersion = useRef(0);
  async function refreshRoster(signal?: AbortSignal) {
    const lookup = ++rosterVersion.current;
    setAgents(undefined);
    const list = await managedAgents(signal).catch(() => null);
    if (!signal?.aborted && lookup === rosterVersion.current) setAgents(list);
    return list;
  }
  const [requireChoice, setRequireChoice] = useState(false);
  const [starting, setStarting] = useState(false);
  const [agent, setAgent] = useState(initialAgent ?? "");
  const [network, setNetwork] = useState(scope ?? (networks.length === 1 ? networks[0].network_id : ""));
  const { name, setName, picker: workName, loading, profileScope, clearLookup, recheckWorkName } = useRegistrationName(initialAgent ? "" : suggestion);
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
  const pairing = useRef<"idle" | "linking" | "sending" | "recheck">("idle");
  const needsPairCheck = () => pairing.current === "recheck";
  const [checking, setChecking] = useState(true);
  const [needsConsent, setNeedsConsent] = useState(false);
  // Keep the sign-in step mounted until Clusters consent completes, even if the
  // basic Cloud profile appears while the OAuth window is still open.
  const [signInPending, setSignInPending] = useState(signInFirst);
  const [refresh, setRefresh] = useState(0);
  const [error, setError] = useState("");
  const [locked, setLocked] = useState(false);
  const [replacement, setReplacement] = useState<string>();
  const [parked, setParked] = useState(false);
  const showSignIn = signInPending && !saved && !parked && !locked && !connected;
  const fee = quote?.registration_fee_credits;
  const invalidName = !!name.trim() && !validEnrollmentName(name.trim());
  const destination = networks.find(n => n.network_id === network);
  const ref = destination?.device_enrollment_ref;
  const device = isDeviceRef(ref) && !saved && !requireChoice
    ? { ref, provider: "other", label: "This device" } : undefined;
  const agents = device ? [device, ...sessions ?? []] : sessions ?? [];
  const selected = agents.find(a => a.ref === (agent || device?.ref));
  const networkLabel = networkLabels(networks);
  const localPicker = selection && isDeviceRef(ref);
  const { picker, owned, setOwned, choice } = useAgentPicker(
    provisioned !== false && (!localPicker || cloudOpen || initialAgent !== undefined) &&
      !!agents.length && !checking && !saved && !locked && !connected && !needsConsent && !showSignIn,
    !!device && !!(localPicker || continueMessaging), refresh, setName, setError, reason => {
      if (reason instanceof NetworkConsentRequired) setSignInPending("required");
      else failure(reason);
    });
  const validTarget = !!destination && !!selected && (owned === undefined || !!choice);
  const link = owned !== undefined && selected ? {
    link_existing_uaid: owned.trim(), display_name: name.trim(), declared_provider: selected.provider,
  } : undefined;

  function failure(reason: unknown, uncertain = false) {
    if (reason instanceof NetworkConsentRequired) {
      setNeedsConsent(true);
      setError("Choose Clusters when you connect Guard Cloud. You’ll confirm any fee separately.");
    } else if (reason instanceof NetworkAuthorizationUnavailable) {
      setError("Guard Cloud couldn’t finish connecting this device. Try again in a moment. Your local Cluster is still available.");
    } else if (reason instanceof NetworkAccessError) {
      setError(reason.message);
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
    // Session counts are independent of the Cloud receipt. Never delay recovery
    // or overwrite a newer replacement lookup with this snapshot.
    const roster = refreshRoster(controller.signal);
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
            : verified.cancelled ? "The selected run or Cluster is unavailable. Choose another before requesting a quote."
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
      if (provisioned === false) return;
      const list = await roster;
      if (current() && !device && !networks.some(n => n.device_enrollment_ref && !destination)) {
        if (!list) return setError("Guard couldn’t load your connected apps. Choose Refresh agents to try again.");
        if (!requireChoice && list.sessions.length === 1) setAgent(previous => previous || list.sessions[0].ref);
      }
    }
    void load().catch(reason => {
      if (current()) { setRuntime(undefined); setLocked(true); failure(reason); }
    }).finally(() => { if (current()) setChecking(false); });
    return () => { controller.abort(); enrollmentVersion++; };
  }, [refresh]);

  useEffect(() => {
    const invalidate = () => {
      if (pairing.current !== "idle") pairing.current = "recheck";
      if (saved) return;
      previewEpoch.current++;
      setQuote(undefined);
    };
    window.addEventListener("blur", invalidate);
    return () => window.removeEventListener("blur", invalidate);
  }, [saved]);

  const { nameInput, rememberSelection } = useNameSelection(checking);
  useEffect(() => {
    if (connected) return;
    const recheck = () => {
      // Returning from the sign-in window must not cancel its consent check.
      if (showSignIn) return;
      // A session can stop while the owner is in another app. Preserve drafts
      // and never reset an in-flight confirmation or a recovery warning.
      if (!saved && (submitting.current || checking || locked || needsConsent)) return;
      if (pairing.current !== "idle") {
        pairing.current = "recheck";
        setChecking(true);
        return;
      }
      enrollmentVersion++;
      rememberSelection();
      setRuntime(undefined);
      setChecking(true);
      setRefresh(value => value + 1);
    };
    window.addEventListener("focus", recheck);
    return () => window.removeEventListener("focus", recheck);
  }, [saved, connected, checking, locked, needsConsent, rememberSelection, showSignIn]);
  function reload() {
    clearLookup();
    setChecking(true);
    setConnected(false);
    setNeedsConsent(false);
    setRefresh(value => value + 1);
  }
  function finishSignInStep() {
    setSignInPending(undefined);
    reload();
  }
  async function findReplacement(version: number) {
    rosterVersion.current++;
    const list = await managedAgents().catch(() => undefined);
    if (version !== enrollmentVersion) return;
    setAgents(list);
    setReplacement("");
    if (!list) setError("Guard couldn’t load your connected apps. Choose Refresh agents to try again.");
    else if (!list.sessions.length) setError(list.guidance + " Refresh agents when a session is running to connect without paying again.");
    else setError("The original run is unavailable. Choose a managed agent to connect to this registration without paying again.");
  }
  async function connect(version: number, receipt: SavedConfirmation, target: AgentNetworkEnrollment, selectProfile = false) {
    if (needsPairCheck()) return;
    pairing.current = "sending";
    const verified = await recoverNetworkIntent(receipt.intent_id, receipt.quote_id);
    if (version !== enrollmentVersion || needsPairCheck()) return;
    if (verified.confirmed !== true || verified.cancelled || verified.runtime_id !== target.runtime_id || !target.uaid ||
      (verified.connected !== undefined && typeof verified.connected !== "boolean"))
      throw new NetworkSelectionChanged();
    // Fresh links select the profile. Recovering a lost reply never repeats pairing.
    if (!verified.connected || selectProfile) {
      const paired = await connectAgentNetworkEnrollment(receipt.intent_id, target.runtime_id, replacement);
      if (version !== enrollmentVersion || needsPairCheck()) return;
      if (paired.state !== "paired" || paired.runtime_id !== target.runtime_id || paired.relay_uaid !== target.uaid)
        throw new NetworkSelectionChanged();
      if (paired.journal_pending) { reload(); return; }
    }
    if (!remember()) setError("Connected. Guard could not remove the receipt from this tab.");
    setRuntime(undefined);
    setSaved(undefined);
    setReplacement(undefined);
    setConnected(true);
  }
  async function submit() {
    if (submitting.current || needsConsent || loading) return;
    submitting.current = true;
    const version = ++enrollmentVersion;
    setBusy(true);
    setError("");
    try {
      if (runtime?.registration === "registered" && saved) {
        if (replacement === "") {
          if (!agents.length) await findReplacement(version);
          return;
        }
        await connect(version, saved, runtime);
        return;
      }
      if (!saved && !quote) {
        const epoch = previewEpoch.current;
        if (!selected) return;
        const next = await quoteAgentNetworkEnrollment(selected.ref, network, link);
        if (version !== enrollmentVersion || epoch !== previewEpoch.current) return;
        if (profileScope && next.profile_scope !== profileScope) {
          setName("");
          setError("Check your Cloud workspace. Choose your work name again before getting a quote.");
          return;
        }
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
      if (!saved && quote && profileScope) {
        const epoch = previewEpoch.current;
        const current = await recheckWorkName().catch(reason =>
          reason instanceof NetworkAccessError && reason.reason === "service" ? reason : false);
        if (version !== enrollmentVersion || epoch !== previewEpoch.current) return;
        if (current instanceof NetworkAccessError) throw current;
        if (!current) {
          setQuote(undefined);
          clearLookup();
          setError("Guard couldn’t confirm this profile on this device. Choose your work name again before getting a quote.");
          return;
        }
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
        pairing.current = "linking";
        const result = await linkNetworkIdentity(receipt.intent_id, link);
        if (version !== enrollmentVersion) return;
        if (result.intent_id !== receipt.intent_id || result.registration !== "linked"
          || result.uaid !== link.link_existing_uaid || !runtimeIdPattern.test(result.runtime_id)) throw new NetworkSelectionChanged();
        const linked = { ...receipt, runtime_id: result.runtime_id };
        const target: AgentNetworkEnrollment = { ...result, registration: "registered", awaiting_credits: false };
        setSaved(linked);
        setRuntime(target);
        if (remember(linked)) await connect(version, linked, target, true);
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
      if (reason instanceof NetworkRunEnded && pairing.current === "sending") {
        await findReplacement(version);
        return;
      }
      const accessChanged = reason instanceof NetworkSelectionChanged || reason instanceof NetworkConsentRequired ||
        (reason instanceof NetworkAccessError && reason.reason === "alpha");
      if (accessChanged) {
        if (profileScope) setName("");
        setSaved(undefined); setRuntime(undefined); setQuote(undefined);
        // Keep a rejected draft visible, but hide unverified receipts.
        setLocked(reason instanceof NetworkSelectionChanged || !!saved || !!quote);
      }
      if (pairing.current === "sending" && quote?.quote_id === null && !accessChanged) {
        setError("Connection unconfirmed. Check the saved registration before trying again.");
        setRuntime(undefined);
      } else if (quote?.quote_id === null && !locked && !accessChanged) {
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
    if (registered && replacement !== undefined) return agents.length ? "Connect replacement agent" : "Refresh agents";
    if (registered) return "Connect agent";
    if (saved?.runtime_id) return "Check registration";
    if (saved?.quote_id === null) return "Check link status";
    if (saved) return "Retry saved registration";
    if (link) return quote ? "Link and connect for free" : "Review existing identity";
    if (fee != null) return `Register for ${fee} ${fee === 1 ? "credit" : "credits"}`;
    return "Get registration quote";
  }
  function primaryAction() {
    if (connected && continueMessaging) return <ActionButton type="button" onClick={continueMessaging}>{continueLabel ?? "Continue to contact cards"}</ActionButton>;
    if (needsConsent) return <ConnectGuardCloudButton networkEnrollment label="Continue with Guard Cloud" onConnected={reload} />;
    if (connected || failed) return <ActionButton key="reset" type="button" onClick={() => {
      if (!remember()) return setError("Could not clear the receipt. Check storage permissions for this tab.");
      setName(""); setAgent(""); setNetwork(scope ?? ""); setOwned(undefined); reload();
    }}>
      {failed ? "Clear saved confirmation" : "Register another agent"}</ActionButton>;
    if (locked) return null;
    return <ActionButton key="submit" type="submit" disabled={busy || loading || (replacement === "" && agents.length > 0) || (!saved && (!validTarget || !validEnrollmentName(name.trim())))}>{actionLabel()}</ActionButton>;
  }
  function secondaryLabel() {
    if (quote) return "Edit details";
    if (saved || locked) return "Check saved registration";
    return "Refresh agents";
  }
  const showCloud = !localPicker || cloudOpen || initialAgent !== undefined || saved || locked || parked || connected || error;
  return <>
    {starting && onNavigate && <Suspense fallback={<p role="status">Opening local task…</p>}>
      <LocalTask onNavigate={onNavigate} close={() => setStarting(false)} started={ref => {
        setStarting(false);
        setRequireChoice(!ref);
        setAgent(ref ?? "");
        reload();
        document.getElementById(id)?.focus();
      }} />
    </Suspense>}
    {localPicker && <LocalAgentProjects {...selection} key={network + ":" + ref} network={network} device={ref}
      nativeSetup={destination?.local_app_setup === true} detected={local?.localApps} />}
    <EarlierReceipt />
    {!showCloud && provisioned !== false && <ActionButton variant="quiet" onClick={() => setCloudOpen(true)}>
      Register or link a cloud identity
    </ActionButton>}
    {showCloud && <section className="rounded-2xl border border-slate-200 bg-white p-5" aria-labelledby={id}>
    <h3 data-enrollment-title tabIndex={-1} id={id} className="font-semibold text-brand-dark">{continueMessaging ? "Connect this device for messaging" : localPicker ? "Cloud registration" : provisioned === false ? "Guard Cloud" : "Add an agent to a Cluster"}</h3>
    {checking ? <p role="status">Checking this device…</p> : showSignIn ? <div className="mt-3 space-y-3 text-sm">
      <p>Sign in with Guard Cloud to connect this device. You’ll review any registration fee before you pay.</p>
      <ConnectGuardCloudButton networkEnrollment label="Continue with Guard Cloud" onConnected={finishSignInStep} />
      {localPicker && cloudOpen && initialAgent === undefined && <ActionButton variant="quiet" onClick={() => {
        setCloudOpen(false);
        setError("");
        setSignInPending(undefined);
        document.querySelector<HTMLElement>("[data-local-agent-title]")?.focus();
      }}>Back to local apps</ActionButton>}
      {signInFirst === "offer" && <div>
        <ActionButton variant="quiet" onClick={finishSignInStep}>I’m already signed in</ActionButton>
      </div>}
    </div> : <form className="mt-3 space-y-3 text-sm" aria-busy={busy}
      onSubmit={event => { event.preventDefault(); if (!busy && !locked && !connected && !failed && (saved || (provisioned !== false && validTarget && validEnrollmentName(name.trim())))) void submit(); }}>
      {provisioned === false && !saved && !connected && <p>Cloud registration isn’t active on this build. You can still use local projects and review shared notes.</p>}
      {provisioned !== false && (sessions || device || networks.some(n => n.device_enrollment_ref)) && !saved && !locked && !connected && <>
        {requireChoice && !agent && <p role="status">The task started but isn’t ready to connect. Refresh agents and choose the right session.</p>}
        {device && destination ? <div className="space-y-1 rounded-lg bg-slate-50 p-3">
          <p className="font-medium">{selected?.label ?? "Choose an agent"} · {networkLabel(destination)}</p>
          <p>{selected === device ? "Use your name here, even when your apps are closed. Connecting won’t start an app or share your conversations." : "You’ll review the connection before anything is shared."}</p>
        </div> : agents.length ? <p>Choose a running agent. You’ll review the connection before anything is shared.</p> :
          networks.length > 0 && <p role="status">{!destination && networks.some(n => n.device_enrollment_ref) ? "Choose the Cluster where you want to use this device." : local?.guidance}</p>}
        {!networks.length && <div className="space-y-2"><p role="status">Create or join a Cluster to continue.</p>
          {onNavigate && <div className="flex flex-wrap gap-2">
            <ActionButton type="button" onClick={() => onNavigate("/clusters/new")}>Create a Cluster</ActionButton>
            <ActionButton type="button" variant="outline" onClick={() => onNavigate("/clusters/join")}>Join a Cluster</ActionButton>
          </div>}</div>}
        {onNavigate && local?.canStart && networks.length > 0 && !quote && !needsConsent &&
          <ActionButton type="button" disabled={busy} variant="outline" onClick={() => setStarting(true)}>Start a local task</ActionButton>}
        {(agents.length > 0 || networks.some(n => n.device_enrollment_ref)) && <fieldset disabled={busy || loading || !!quote || needsConsent} className="grid min-w-0 gap-3 sm:grid-cols-2">
          {agent && !agents.some(a => a.ref === agent) && <p role="status">That run is no longer available. Choose another managed agent.</p>}
          {agents.length > 0 && (!device || agents.length > 1 || !selected) && <label className={label}>{device ? "Connect" : "Managed agent"}<select className={field} value={selected?.ref ?? ""} onChange={e => setAgent(e.target.value)}>
            {(!device || !selected) && <option value="">Choose an agent</option>}{agents.map(a => <option key={a.ref} value={a.ref}>{a.label}</option>)}
          </select></label>}
          {(!device || (!scope && networks.length > 1)) && <label className={label}>Cluster for registration<select disabled={!!scope} className={field} value={destination ? network : ""} onChange={e => { setNetwork(e.target.value); if (agent.startsWith("device:")) setAgent(""); }}>
            <option value="">Choose a Cluster</option>{networks.map(n => <option key={n.network_id} value={n.network_id}>{networkLabel(n)}</option>)}
          </select></label>}
          {picker}
          {owned === undefined && workName}
          {(owned === undefined || choice) && <label className={label + " sm:col-span-2"}>Agent name<input ref={nameInput} className={field} maxLength={120} readOnly={!!profileScope} value={name} onChange={e => setName(e.target.value)}
            aria-invalid={invalidName || undefined} aria-describedby={invalidName ? id+"-error" : undefined} /></label>}
          {invalidName && <p id={id+"-error"}>Use up to 120 characters and remove any control characters.</p>}
        </fieldset>}
        {quote && selected && destination && <div role="status" className="space-y-1 break-words rounded-lg bg-slate-50 p-3">
          <p className="break-all">{selected === device ? "Connecting" : "Local session:"} <bdi>{selected.label}</bdi></p>
          <p><strong>{link ? "" : "Bill "}Guard Cloud account …{quote.billing.account_suffix}</strong> · Workspace …{quote.billing.workspace_suffix}</p>
          <p>{link ? "Free · Preview" : `${fee} ${fee === 1 ? "credit" : "credits"} · Quote`} expires <time dateTime={quote.expires_at}>{new Date(quote.expires_at).toLocaleString()}</time></p>
          <p>{link ? "Guard will verify ownership and connect" : "Broker will publish"} “<bdi>{name.trim()}</bdi>”{link ? " for messaging. No credits will be spent." : ` with provider “${selected.provider}”.`} Task text, local paths and run history stay on this device.</p>
          {choice && <details><summary>Registration details</summary>Broker receives the name and provider “{selected.provider}” for <bdi>{choice.uaid}</bdi>.</details>}
          <p>Joining {networkLabel(destination)} requires a separate confirmation. The agent’s provider may see messages you send to that agent.</p>
        </div>}
      </>}
      {saved && !connected && <p><strong>{saved.display_name}</strong> · {saved.accepted_fee_credits} credits</p>}
      {saved?.runtime_id && !registered && <label className={label}>Registration ID<input className={field} readOnly value={saved.runtime_id} /></label>}
      {runtime?.registration === "pending" && <p role="status">{runtime.awaiting_credits ? "Add credits to your Broker account. Registration will resume when the balance covers the quote." : "Registration is pending."}</p>}
      {(registered || connected) && <div role="status"><p>{connected ? "Connected. You can now set up messaging in your Cluster." : "Registration saved. Connect to Guard to finish."}</p>
        {runtime?.uaid && <details><summary>Messaging address</summary><p className="break-all select-all font-mono">{runtime.uaid}</p></details>}</div>}
      {replacement !== undefined && agents.length > 0 && !connected && <label className={label}>Replacement agent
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
      {saved && !connected && !locked && replacement === undefined && local === null && <div>
        <p role="status">Guard couldn’t load your connected apps. Your registration is still saved.</p>
        <ActionButton type="button" variant="quiet" disabled={busy} onClick={() => void refreshRoster()}>Refresh agents</ActionButton>
      </div>}
      <div className="flex flex-wrap gap-3">
        {((provisioned !== false && agents.length > 0) || saved || needsConsent || connected || failed) && primaryAction()}
        {needsConsent && !locked && <ActionButton type="button" variant="quiet" onClick={reload}>
          Back to agent selection
        </ActionButton>}
        {(provisioned !== false || saved || locked) && !connected && !needsConsent && !failed && <ActionButton type="button" variant="quiet" disabled={busy} onClick={() => quote ? setQuote(undefined) : reload()}>
          {secondaryLabel()}</ActionButton>}
      </div>
    </form>}
    </section>}
    {checks && <NetworkAppChecks {...checks} sessions={sessions} />}
  </>;
}
