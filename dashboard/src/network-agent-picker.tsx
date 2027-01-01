import { useEffect, useId, useRef, useState } from "react";
import { enrollmentRef, readSwarm } from "./swarm/api";
import { listOwnedAgents, NetworkAccessError, NetworkConsentRequired, type OwnedPage } from "./network-enrollment-api";
import { ActionButton } from "./approval-center-primitives";
import { ambiguousLabels } from "./network-choice-labels";

export const field = "mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm";
export const label = "block text-sm font-medium text-brand-dark";

// Offsets count registry index positions. Each page scans 20 before ownership
// checks, so even an empty page with more=true advances by 20.
const registryPageSize = 20;
const lookupError = "We couldn’t load your registered agents. Nothing was linked or charged. Try again.";

export async function managedAgents(signal?: AbortSignal) {
  const snapshot = await readSwarm(signal);
  const agents = snapshot.agents.flatMap(a => {
    const ref = enrollmentRef(a);
    if (!ref) return [];
    const provider = ["openclaw", "grok", "dot", "muse", "api"].includes(a.harness) ? a.harness : "other";
    const tool = snapshot.adapters.find(adapter => adapter.id === a.harness)?.label || a.harness;
    const label = a.label && a.label !== tool ? a.label + " · " + tool : tool;
    return [{ ref, provider, label, id: a.id, harness: a.harness }];
  });
  const ambiguous = ambiguousLabels(agents.map(a => a.label));
  const sessions = agents.map(({ ref, provider, label, id, harness }) => ({
    ref, provider, harness, label: ambiguous(label) ? label + " · " + id : label,
  }));
  const launchers = snapshot.adapters.filter(a => a.installed && a.launch_supported);
  const tools = launchers.map(a => a.label);
  const guidance = tools.length
    ? "Start a local task with " + new Intl.ListFormat("en", { type: "disjunction" }).format(tools) + "."
    : "Set up a device profile below while your apps are closed. To connect this device directly, update Guard and reopen the Cluster.";
  // An observed app is a suggestion only. Never turn a process into a managed session.
  const localApps = [...snapshot.adapters.filter(a => a.installed).map(a => a.id),
    ...snapshot.agents.map(a => a.harness)];
  return { sessions, guidance, localApps, canStart: tools.length > 0 };
}

export function useManagedRoster() {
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
  return { local, sessions, refreshRoster, rosterVersion, setAgents };
}

export function useAgentPicker(active: boolean, preferExisting: boolean, suggestedName: string, refresh: number, setName: (value: string) => void,
  setError: React.Dispatch<React.SetStateAction<string>>, failure: (error: unknown) => void) {
  const id = useId();
  const [owned, setOwned] = useState<string | undefined>(preferExisting ? "" : undefined);
  const [page, setPage] = useState<OwnedPage>();
  const [offset, setOffset] = useState(0);
  const [lookupFailed, setLookupFailed] = useState(false);
  const [away, setAway] = useState(false);
  const firstLookup = useRef(preferExisting);
  const lookingUp = active && owned !== undefined && !away;
  useEffect(() => {
    if (!lookingUp) {
      setPage(undefined);
      return;
    }
    let current = true;
    // Only the user's initial choice can suggest an identity. A refresh may be a different account.
    const suggest = firstLookup.current;
    setPage(undefined);
    setOwned("");
    setLookupFailed(false);
    void listOwnedAgents(offset).then(result => {
      if (!current) return;
      firstLookup.current = false;
      setPage(result);
      if (suggest && offset === 0 && result.more === false && result.agents.length === 1 && result.agents[0].name?.trim()) {
        setOwned(result.agents[0].uaid);
        setName(result.agents[0].name);
      }
      setError(previous => previous === lookupError ? "" : previous);
    }).catch(reason => {
      if (!current) return;
      setLookupFailed(true);
      if (reason instanceof NetworkConsentRequired || reason instanceof NetworkAccessError) failure(reason);
      else setError(lookupError);
    });
    return () => { current = false; };
  }, [lookingUp, offset, refresh]);

  useEffect(() => {
    if (!active || owned === undefined) {
      setAway(false);
      return;
    }
    const invalidate = () => {
      setAway(true);
      setOwned("");
      setName("");
    };
    const resume = () => setAway(false);
    window.addEventListener("blur", invalidate);
    window.addEventListener("focus", resume);
    return () => {
      window.removeEventListener("blur", invalidate);
      window.removeEventListener("focus", resume);
    };
  }, [active, owned, setName]);

  const registeredName = (name: string | null) => name?.trim() || "Registered agent";
  const ambiguous = ambiguousLabels(page?.agents.map(a => registeredName(a.name)) ?? []);
  const picker = <>
    <fieldset className="grid min-w-0 gap-2 sm:col-span-2 sm:grid-cols-2">
      <legend className="mb-1 font-medium">Which agent should people see?</legend>
      {[true, false].map(existing => <label key={String(existing)} className="flex cursor-pointer items-start gap-2 rounded-xl border border-brand-dark/15 p-3 has-[:checked]:border-brand-blue has-[:checked]:bg-surface-1">
        <input type="radio" name={id} className="mt-1" checked={existing === (owned !== undefined)}
          onChange={() => {
            firstLookup.current = existing;
            setOwned(existing ? "" : undefined); setPage(undefined); setName(existing ? "" : suggestedName); setOffset(0); setError("");
          }} />
        <span><strong>{existing ? "Link an existing agent" : "Register a new agent"}</strong>
          <span className="block text-xs">{existing ? "Free · Use a name from Guard Cloud" : "Review the price before paying"}</span></span>
      </label>)}
    </fieldset>
    {owned !== undefined && <div className="min-w-0 space-y-2 sm:col-span-2">
      {lookingUp && !page && !lookupFailed && <p role="status">Finding your registered agents…</p>}
      {page && page.agents.length > 0 && <label className={label}>Registered agent
        <select className={field} value={owned} onChange={event => {
          const value = event.target.value;
          setOwned(value);
          setName(page.agents.find(item => item.uaid === value)?.name ?? "");
        }}>
          <option value="">Choose from your account</option>
          {page.agents.map(({ name, uaid }, index) => <option key={uaid} value={uaid}>
            {registeredName(name)}{(!name?.trim() || ambiguous(registeredName(name))) && " · " + (offset + index + 1) + " · …" + uaid.slice(-8)}
          </option>)}
        </select></label>}
      {page && !page.agents.length && <p role="status">{offset || page.more ? "No available agents on this page." : "No registered agents found in this account. Check your account or choose Register a new agent to see the price."}</p>}
      {page && [offset > 0 && -registryPageSize, page.more && registryPageSize].map(step => step && <ActionButton key={step} type="button" variant="quiet"
        onClick={() => { setPage(undefined); setOwned(""); setName(""); setOffset(offset + step); }}>{step < 0 ? "Previous agents" : "More agents"}</ActionButton>)}
    </div>}
  </>;
  return { picker, owned, setOwned, choice: page?.agents.find(item => item.uaid === owned) };
}
