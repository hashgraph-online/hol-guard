import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { useNetworkDraft } from "./use-network-draft";
import type { GuardCloudUserProfile } from "./guard-types";
import { HiMiniComputerDesktop } from "react-icons/hi2";
import { ActionButton } from "./approval-center-primitives";
import { ConnectGuardCloudButton } from "./connect-guard-cloud-button";
import { ProfileDevices } from "./network-profile-devices";
import { profileLabels, workNameProblem } from "./network-choice-labels";
import { deviceProfiles, NetworkAccessError, NetworkAuthorizationUnavailable, NetworkConsentRequired,
  type DeviceProfilePage, type ProfileAction } from "./network-enrollment-api";

// A missing snapshot during reconnect is not a sign-out. Keep the last known
// identity so a switch across a gap still clears both forms before paint.
export function useEnrollmentScope(profile?: GuardCloudUserProfile | null, workspace?: string | null) {
  const last = useRef<{ email?: string; workspace?: string }>({});
  const [revision, reset] = useState(0);
  const email = profile?.email;
  const signedOut = profile === null;
  useLayoutEffect(() => {
    const previous = last.current;
    const changed = (email && previous.email && email !== previous.email) ||
      (workspace && previous.workspace && workspace !== previous.workspace);
    if (changed || (signedOut && (previous.email || previous.workspace))) reset(n => n + 1);
    last.current = signedOut ? {} : { email: email || previous.email, workspace: workspace || previous.workspace };
  }, [email, workspace, signedOut]);
  return revision;
}

export function NetworkProfiles({ cloudProfile, onInviteSetup, inviteExpired, picker }: {
  picker?: boolean;
  inviteExpired?: boolean;
  cloudProfile?: GuardCloudUserProfile | null;
  onInviteSetup?: (pending: boolean) => void;
}) {
  const [open, setOpen] = useState(false);
  const [page, setPage] = useState<DeviceProfilePage>();
  const [devices, setDevices] = useState<string>();
  const [provider, setProvider] = useState<"Grok" | "Muse">();
  const [draft, setName] = useState<string>();
  const resume = useRef<Exclude<ProfileAction, { action: "list" }> | undefined>(undefined);
  const [edit, setEdit] = useState<{ create: string } | { rename: string }>();
  const returnFocus = useRef<HTMLButtonElement | HTMLAnchorElement | null>(null);
  const resultNotice = useRef<HTMLParagraphElement>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | NetworkAccessError>("");
  const [consent, setConsent] = useState(false);
  const [notice, setNotice] = useState("");
  const generation = useRef(0);
  const active = useRef(false);
  const editor = useRef<HTMLFormElement>(null);
  const hint = useId();
  const current = page?.profiles[0];
  const profileLabel = profileLabels(page?.profiles);
  const suggestion = cloudProfile?.display_name?.trim() ?? "";
  const target = edit && "rename" in edit ? page?.profiles.find(p => p.id === edit.rename) : undefined;
  const original = target?.name ?? (!current && suggestion.length <= 80 && !suggestion.includes("@") ? suggestion : "");
  const name = draft ?? original;
  useNetworkDraft(!!draft?.trim() && (!page || draft.trim() !== original));
  const duplicate = page?.profiles.some(p => p.id !== target?.id && p.name.normalize("NFC") === name.trim().normalize("NFC"));
  const problem = workNameProblem(name) || (duplicate ? "You already have a profile with this name. Choose a different name." : "");
  const canSave = !pending && !!name.trim() && !problem && name.trim() !== target?.name;

  useEffect(() => {
    const form = editor.current;
    if (!form) {
      const target = returnFocus.current ?? resultNotice.current;
      if (document.activeElement === document.body) target?.focus();
      returnFocus.current = null;
      return;
    }
    form.scrollIntoView({ block: "center" });
    form.querySelector("input")?.focus({ preventScroll: true });
  }, [page, edit]);

  function close() {
    generation.current++;
    active.current = false;
    resume.current = undefined;
    setOpen(false);
    setProvider(undefined);
    setDevices(undefined);
    setPage(undefined);
    setName(undefined);
    setEdit(undefined);
    setConsent(false);
    setPending(false);
    setNotice("");
    setError("");
  }

  useEffect(() => () => { generation.current++; }, []);
  useLayoutEffect(() => {
    if (!pending || !onInviteSetup) return;
    onInviteSetup(true);
    return () => onInviteSetup(false);
  }, [pending, onInviteSetup]);
  useEffect(() => {
    if (consent || error instanceof NetworkAccessError) return;
    // A suspended draft stays hidden until a foreground account check succeeds.
    const hide = () => { if (document.hidden && !resume.current) close(); };
    document.addEventListener("visibilitychange", hide);
    return () => document.removeEventListener("visibilitychange", hide);
  }, [consent, error]);

  function prepareCloud(result: DeviceProfilePage, app: "Grok" | "Muse") {
    const owner = result.profiles[0];
    if (!owner) return;
    if (!owner.thisDevice) {
      setProvider(undefined);
      setNotice(`Link your default profile to this computer first. Then choose Connect ${app}.`);
      return;
    }
    const suggested = `${owner.name}’s ${app}`;
    const label = workNameProblem(suggested) ? app : suggested;
    const existing = result.profiles.find(p => p.name.normalize("NFC") === label.normalize("NFC"));
    if (existing) {
      setProvider(undefined);
      setNotice(`A profile named “${label}” already exists. Choose ${existing.thisDevice ? "Devices" : "Use here"} if it belongs to your ${app} account. Otherwise choose Add another profile.`);
      return;
    }
    setEdit({ create: crypto.randomUUID() });
    setName(label);
    setNotice(`Give ${app} its own inbox. Your usual profile stays separate.${app === "Grok" ? " All Bots on this Grok account share one computer." : ""}`);
  }

  async function run(input: ProfileAction = { action: "list" }, startProvider = provider) {
    if (active.current || inviteExpired) return;
    active.current = true;
    const ticket = ++generation.current;
    setOpen(true);
    setDevices(undefined);
    setPending(true);
    setConsent(false);
    setError("");
    setNotice("");
    try {
      const result = await deviceProfiles(input);
      if (ticket !== generation.current) return;
      if (resume.current && document.hidden) {
        setError("Refresh profiles when you return to Guard to verify your account.");
        return;
      }
      setPage(result);
      const saved = resume.current;
      resume.current = undefined;
      const restore = saved && saved.scope === result.scope && (
        (saved.action === "setup" && !result.profiles.length) ||
        (saved.action === "create" && result.profiles[0]?.thisDevice) ||
        (saved.action === "rename" && result.profiles.some(p =>
          p.thisDevice && p.id === saved.profile_id && p.name === saved.expected_name))
      );
      const exists = saved && saved.scope === result.scope && "name" in saved &&
        result.profiles.some(p => p.name.normalize("NFC") === saved.name.normalize("NFC"));
      if (restore && !exists && "name" in saved) {
        setName(saved.name);
        setNotice("Review your work name and save again to finish.");
      } else {
        if (saved) setProvider(undefined);
        if (exists) setNotice("A profile with this name already exists. Check the list before making changes.");
        setEdit(undefined);
        setName(undefined);
      }
      if (input.action === "setup") {
        const connected = result.profiles[0].name === input.name
          ? "Device connected."
          : "Already connected. We kept your existing work name. Choose Rename to change it.";
        setNotice(onInviteSetup ? connected : connected + " Choose a Cluster to join or create your own.");
      }
      if (input.action === "create") {
        returnFocus.current = null;
        setNotice("Profile added. Your default is unchanged.");
        if (startProvider) {
          setProvider(undefined);
          const matches = result.profiles.filter(p => p.thisDevice && !p.isDefault &&
            p.name.normalize("NFC") === input.name.normalize("NFC") && !page?.profiles.some(old => old.id === p.id));
          if (matches.length === 1) {
            setDevices(matches[0].id);
            setNotice(`Profile ready. Copy the setup steps to ${startProvider === "Grok" ? "your main Grok Bot" : "Muse"} to connect it.`);
          } else setNotice(`Check your profiles before continuing with ${startProvider}.`);
        }
      } else if (startProvider && !saved && (input.action === "list" || input.action === "setup")) {
        prepareCloud(result, startProvider);
      }
      if (input.action === "rename") setNotice("Private profile renamed. Your default is unchanged.");
      if (input.action === "default") setNotice("Default updated. Existing work stays with its original profile.");
    } catch (reason) {
      if (ticket !== generation.current) return;
      setPage(undefined);
      if ((reason instanceof NetworkConsentRequired || reason instanceof NetworkAuthorizationUnavailable || reason instanceof NetworkAccessError)
        && "name" in input) resume.current = input;
      if (reason instanceof NetworkConsentRequired) {
        setConsent(true);
        return;
      }
      if (!resume.current) {
        if (input.action !== "list") setProvider(undefined);
        setEdit(undefined);
        setName(undefined);
      }
      if (reason instanceof NetworkAccessError) setError(reason);
      else if (reason instanceof NetworkAuthorizationUnavailable) {
        setError("Guard couldn’t verify your sign-in. Check your connection, unlock your device if needed, then refresh profiles.");
      }
      else setError("We couldn’t confirm your profiles. Check your account and refresh before making changes.");
    } finally {
      if (ticket === generation.current) {
        active.current = false;
        setPending(false);
      }
    }
  }

  if (inviteExpired && !open) return null;
  let saveLabel = "Set up this device";
  if (target) saveLabel = "Save name";
  else if (edit) saveLabel = provider ? `Create ${provider} profile` : "Save profile";
  let retryLabel = "Refresh profiles";
  if (error instanceof NetworkAccessError) {
    retryLabel = error.reason === "service" ? "Check availability" : "Check alpha access";
  }
  let description = "Your agent apps can stay closed while you set up this device and join a Cluster. An agent needs an active session and your permission to reply.";
  if (picker && consent && provider) description = `Sign in to Guard Cloud to set up a separate inbox for ${provider}.`;
  else if (picker) description = "Connect your account, then schedule inbox checks so your agent can reply while its app is closed.";
  else if (inviteExpired) description = "Your private profile is separate from the expired invite.";
  else if (onInviteSetup) description = "Optional. Set up your work profile here. Your invite stays on this device and your work name stays out of the join request.";
  const cloudTitle = provider ? `Connect ${provider}` : "In the cloud";
  return <section aria-label="Device profiles" className={picker
    ? "rounded-xl border border-blue-200 bg-blue-50 p-4 text-sm leading-6 text-brand-dark sm:p-5"
    : "border-t border-brand-dark/10 pt-6 text-sm leading-6 text-brand-dark"}>
    {picker && <h2 data-enrollment-title tabIndex={-1} className="mb-2 text-lg font-semibold">Choose your agents</h2>}
    <div className="flex flex-wrap items-center gap-3">
      {!picker && <HiMiniComputerDesktop aria-hidden="true" className="size-6" />}
      <div className="min-w-0 flex-1 basis-48">
        {picker ? <h3 className="font-semibold">{cloudTitle}</h3> : <h2 className="font-semibold">This device</h2>}
        <p className="text-slate-600">{description}</p>
      </div>
      <div className="flex w-full flex-wrap items-center gap-2 lg:w-auto">
      {!onInviteSetup && !devices && !edit && !provider && !pending && !error && !consent &&
        (!page || current?.thisDevice) && (["Grok", "Muse"] as const).map(app => <ActionButton key={app} variant={picker ? "primary" : "outline"} onClick={() => {
          setProvider(app);
          if (page) prepareCloud(page, app);
          else void run({ action: "list" }, app);
        }}>Connect {app}</ActionButton>)}
      <ActionButton variant="quiet" aria-expanded={open} onClick={() => {
        if (open) return close();
        void run();
      }}>
        {open ? "Close profiles" : "Set up or manage profiles"}
      </ActionButton>
      </div>
    </div>
    {open && <fieldset disabled={inviteExpired} className="mt-4 min-w-0 space-y-3 border-t border-slate-200 pt-4">
      {pending && <p role="status">Checking your device and profiles…</p>}
      {notice && <p role="status" ref={resultNotice} tabIndex={-1}>{notice}</p>}
      {consent && <ConnectGuardCloudButton networkEnrollment label="Continue with Guard Cloud" onConnected={() => void run()} />}
      {error && <>
        <p role="alert">{typeof error === "string" ? error : error.message}</p>
        <ActionButton variant="quiet" onClick={() => void run()}>
          {retryLabel}
        </ActionButton>
      </>}
      {page && <>
        {provider && !current && <p>First set up this computer with your name. Then choose a separate name for {provider}.</p>}
        <details className="text-slate-600">
          <summary className="cursor-pointer">Guard Cloud account details</summary>
          <p>Account ending in {page.account.account_suffix}</p>
          <p>Workspace ending in {page.account.workspace_suffix}</p>
        </details>
        {page.profiles.filter(p => !devices || p.id === devices).map(profile => <div key={profile.id} className="flex flex-wrap items-center gap-2">
          <bdi className="min-w-0 break-all font-semibold">{profileLabel(profile)}</bdi>
          {profile.isDefault && <span className="rounded-full bg-slate-100 px-2 py-1">Default</span>}
          {!profile.thisDevice && <span>On another device</span>}
          {devices ? <ProfileDevices scope={page.scope} profile={{ ...profile, name: profileLabel(profile) }}
            cloudName={profile.thisDevice && !profile.isDefault ? profile.name : undefined} refresh={() => void run()} /> :
            <ActionButton variant="quiet" disabled={pending || !!edit}
              aria-label={profile.thisDevice ? `Devices for ${profileLabel(profile)}` : `Use ${profileLabel(profile)} here`}
              onClick={() => { setDevices(profile.id); setNotice(""); }}>
              {profile.thisDevice ? "Devices" : "Use here"}
            </ActionButton>}
          {!devices && profile.thisDevice && <ActionButton variant="quiet" disabled={pending || !!edit}
            ref={button => { if (button && target?.id === profile.id) returnFocus.current = button; }}
            aria-label={`Rename ${profileLabel(profile)}`}
            onClick={() => { setEdit({ rename: profile.id }); setNotice(""); }}>Rename</ActionButton>}
          {!devices && !profile.isDefault && profile.thisDevice && <ActionButton variant="quiet" disabled={pending || !!edit}
            aria-label={`Make ${profileLabel(profile)} the default`}
            onClick={() => void run({ action: "default", scope: page.scope, profile_id: profile.id })}>Make default</ActionButton>}
        </div>)}
        {current && !current.thisDevice && !devices && <p>Choose your profile, then approve this computer on a linked device.</p>}
        {current?.thisDevice && !devices && !target && <ActionButton variant="quiet" disabled={pending || !!edit}
          ref={button => { if (button && edit && "create" in edit) returnFocus.current = button; }}
          onClick={() => { setEdit({ create: crypto.randomUUID() }); setNotice(""); }}>Add another profile</ActionButton>}
        {(!current || edit) && <form ref={editor} className="max-w-md space-y-3" onSubmit={event => {
          event.preventDefault();
          if (!canSave) return;
          const identity = { name: name.trim(), scope: page.scope };
          if (target) void run({ ...identity, action: "rename", profile_id: target.id, expected_name: target.name });
          else if (edit && "create" in edit) void run({ ...identity, action: "create", request_id: edit.create });
          else if (!current) void run({ ...identity, action: "setup" });
        }}>
          <label className="block font-medium">Work name
            <input className="mt-1 block min-h-11 w-full rounded-lg border border-slate-300 px-3 text-base" value={name}
              placeholder="Your name or work username" aria-invalid={!!problem}
              aria-describedby={problem ? `${hint}-error` : hint}
              onChange={event => setName(event.target.value)} required disabled={pending} />
          </label>
          {problem && <p id={`${hint}-error`} role="alert">{problem}</p>}
          <div role="group" aria-label="Profile preview" className="rounded-lg bg-surface-1 p-4">
            <p className="text-sm text-slate-600">Private profile · Guard Cloud</p>
            <bdi className="block break-all font-semibold">{!problem && name.trim() || "Your work name"}</bdi>
            <p id={hint} className="mt-1 text-slate-700">{target
              ? "Only your private name changes. Nothing is published."
              : "Setup is free. Guard Cloud saves your name and device connection. Nothing is published or shared with teammates."}</p>
          </div>
          <ActionButton type="submit" disabled={!canSave}>{saveLabel}</ActionButton>
          {edit && <ActionButton type="button" variant="quiet" disabled={pending}
            onClick={() => { setName(undefined); setEdit(undefined); setProvider(undefined); setNotice(""); }}>Cancel</ActionButton>}
        </form>}
      </>}
    </fieldset>}
  </section>;
}
