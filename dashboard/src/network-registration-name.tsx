import { useCallback, useEffect, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { field, label } from "./network-agent-picker";
import { ConnectGuardCloudButton } from "./connect-guard-cloud-button";
import { deviceProfiles, NetworkConsentRequired, type DeviceProfilePage } from "./network-enrollment-api";

// Choosing a work name copies a label into the publication preview. It grants
// no profile access and never sends a profile identifier with the registration.
export function useRegistrationName() {
  const [manual, setManual] = useState("");
  const [page, setPage] = useState<DeviceProfilePage>();
  const [selected, select] = useState("");
  const [message, setMessage] = useState("");
  const [loading, setLoading] = useState(false);
  const [consent, setConsent] = useState(false);
  const generation = useRef(0);
  const away = useRef(false);
  const setName = useCallback((value: string) => {
    generation.current++;
    setManual(value);
    setConsent(false);
    setPage(undefined);
    setMessage("");
    setLoading(false);
    select("");
  }, []);
  const clearLookup = useCallback(() => {
    if (page || loading) setName(manual);
  }, [page, loading, manual, setName]);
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
        setMessage("Set up this computer in Networks or type an agent name here.");
        return;
      }
      setPage({ ...result, profiles });
      select((profiles.find(p => p.isDefault) ?? profiles[0]).id);
    } catch (error) {
      if (current !== generation.current) return;
      if (error instanceof NetworkConsentRequired) setConsent(true);
      else setMessage("Couldn’t load your profiles. Try again or type an agent name.");
    } finally {
      if (current === generation.current) setLoading(false);
    }
  }

  const picker = <div className="min-w-0 space-y-2 sm:col-span-2">
    {page && <>
      {page.profiles.length > 1 && <label className={label}>Work profile
        <select className={field} value={selected} onChange={e => select(e.target.value)}>
          {page.profiles.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select>
      </label>}
      <p>This name will be public if you confirm registration. Changing your profile later won’t rename the public agent.</p>
      <ActionButton type="button" variant="quiet" onClick={() => setName(manual)}>Use another name</ActionButton>
    </>}
    {consent && <>
      <p>Allow Networks in Guard Cloud to use your work name, or type a name below.</p>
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
  return { name: consent ? "" : (page?.profiles.find(p => p.id === selected)?.name ?? manual), setName,
    picker, loading, clearLookup, profileScope: page?.scope };
}
