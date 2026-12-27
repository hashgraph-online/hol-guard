import { useCallback, useEffect, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { field, label } from "./network-agent-picker";
import { profileLabels } from "./network-choice-labels";
import { ConnectGuardCloudButton } from "./connect-guard-cloud-button";
import { deviceProfiles, NetworkAccessError, NetworkConsentRequired, type DeviceProfilePage } from "./network-enrollment-api";

// The session recheck temporarily unmounts the form when Guard regains focus.
export function useNameSelection(checking: boolean) {
  const nameInput = useRef<HTMLInputElement>(null);
  const selection = useRef<[number, number, "forward" | "backward" | "none"] | null>(null);
  const rememberSelection = useCallback(() => {
    const input = nameInput.current;
    if (input && !input.readOnly && document.activeElement === input)
      selection.current = [input.selectionStart ?? 0, input.selectionEnd ?? 0, input.selectionDirection ?? "none"];
  }, []);
  useEffect(() => {
    if (checking) return;
    const range = selection.current;
    selection.current = null;
    const input = nameInput.current;
    if (!range || !input || input.readOnly || document.activeElement !== document.body) return;
    input.focus();
    input.setSelectionRange(...range);
  }, [checking]);
  return { nameInput, rememberSelection };
}

// Choosing a work name copies a label into the publication preview. It grants
// no profile access and never sends a profile identifier with the registration.
export function useRegistrationName(suggestion = "") {
  const value = suggestion.trim();
  const suggestedName = value.length <= 80 && !/[@\p{Cc}\p{Bidi_Control}]/u.test(value) ? value : "";
  const [manual, setManual] = useState(suggestedName);
  const [page, setPage] = useState<DeviceProfilePage>();
  const [selected, select] = useState("");
  const [message, setMessage] = useState("");
  const [loading, setLoading] = useState(false);
  const [consent, setConsent] = useState(false);
  const generation = useRef(0);
  const away = useRef(false);
  const clearLookup = useCallback(() => {
    generation.current++;
    setPage(undefined);
    setMessage("");
    setLoading(false);
    select("");
  }, []);
  const setName = useCallback((value: string) => {
    clearLookup();
    setConsent(false);
    setManual(value);
  }, [clearLookup]);
  useEffect(() => {
    const blur = () => { away.current = true; clearLookup(); };
    const focus = () => { away.current = false; };
    window.addEventListener("blur", blur);
    window.addEventListener("focus", focus);
    return () => {
      window.removeEventListener("blur", blur);
      window.removeEventListener("focus", focus);
    };
  }, [clearLookup]);
  useEffect(() => () => { generation.current++; }, []);

  async function lookup() {
    setConsent(false);
    setLoading(true);
    setMessage("");
    const current = ++generation.current;
    try {
      const result = await deviceProfiles({ action: "list" });
      if (current !== generation.current) return;
      const profiles = result.profiles.filter(p => p.thisDevice);
      if (!profiles.length) {
        setMessage("Set up this computer in Clusters or type an agent name here.");
        return;
      }
      setPage({ ...result, profiles });
      select(profiles.find(p => p.isDefault)?.id ?? "");
    } catch (error) {
      if (current !== generation.current) return;
      if (error instanceof NetworkConsentRequired) setConsent(true);
      else if (error instanceof NetworkAccessError) setMessage(error.message);
      else setMessage("Couldn’t load your profiles. Try again or type an agent name.");
    } finally {
      if (current === generation.current) setLoading(false);
    }
  }

  const profileLabel = profileLabels(page?.profiles);
  const picker = <div className="min-w-0 space-y-2 sm:col-span-2">
    {page && <>
      {!selected && <p role="status">Your default profile isn’t linked to this computer. Choose a profile to use for registration.</p>}
      {(page.profiles.length > 1 || !page.profiles[0].isDefault) && <label className={label}>Work profile
        <select className={field} value={selected} onChange={e => select(e.target.value)}>
          {!selected && <option value="" disabled>Choose a profile</option>}
          {page.profiles.map(p => <option key={p.id} value={p.id}>{profileLabel(p)}</option>)}
        </select>
      </label>}
      {selected && <p>This name will be public if you confirm registration. Changing your profile later won’t rename the public agent.</p>}
      <ActionButton type="button" variant="quiet" onClick={() => setName(manual)}>Use another name</ActionButton>
    </>}
    {consent && <>
      <p>Allow Clusters in Guard Cloud to use your work name, or type a name below.</p>
      <ConnectGuardCloudButton networkEnrollment label="Continue with Guard Cloud" onConnected={() => {
        if (away.current || document.hidden || !document.hasFocus()) {
          setConsent(false);
          setMessage("Connected. Choose Use my work name to load your profiles.");
        } else void lookup();
      }} />
      {manual && <ActionButton type="button" variant="quiet" onClick={() => setName(manual)}>Keep my typed name</ActionButton>}
    </>}
    {!page && !consent && <ActionButton type="button" variant="quiet" disabled={loading} onClick={() => void lookup()}>
      {loading ? "Checking profiles…" : "Use my work name"}
    </ActionButton>}
    {message && <p role="status">{message}</p>}
  </div>;
  const name = page ? page.profiles.find(p => p.id === selected)?.name ?? "" : manual;
  async function recheckWorkName() {
    if (!page || !selected || !name) return false;
    const current = await deviceProfiles({ action: "list" });
    return current.scope === page.scope && current.profiles.some(p =>
      p.id === selected && p.thisDevice && p.name === name);
  }
  return { suggestedName, name: consent ? "" : name, setName,
    picker, loading, clearLookup, profileScope: page?.scope, recheckWorkName };
}
