import { useEffect, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { ConnectGuardCloudButton } from "./connect-guard-cloud-button";
import { deviceProfiles, inboxRequests, NetworkAccessError, NetworkConsentRequired, type DeviceProfilePage } from "./network-enrollment-api";
import type { AgentNetworkJoinRequest } from "./guard-api";

export type CloudOffer = { request: AgentNetworkJoinRequest; name: string; id: string; scope: string };

export async function stillAvailable(offer: CloudOffer) {
  const page = await deviceProfiles({ action: "list" });
  if (page.scope !== offer.scope || !page.profiles.some(p =>
    p.id === offer.id && p.name === offer.name && !p.isDefault && p.thisDevice)) return false;
  return (await inboxRequests(offer.scope, offer.id)).some(item =>
    item.key_package === offer.request.key_package && item.relay_uaid === offer.request.relay_uaid);
}

export function InboxRequests({ disabled, select }: {
  disabled: boolean;
  select: (offer: CloudOffer) => void;
}) {
  const [page, setPage] = useState<DeviceProfilePage>();
  const [busy, setBusy] = useState(false);
  const [needsConsent, setNeedsConsent] = useState(false);
  const [message, setMessage] = useState("");
  const [choices, setChoices] = useState<CloudOffer[]>([]);
  const ticket = useRef(0);
  useEffect(() => () => { ++ticket.current; }, []);

  async function load(id?: string) {
    const current = ++ticket.current;
    setBusy(true);
    setNeedsConsent(false);
    setChoices([]);
    setMessage("");
    try {
      const list = await deviceProfiles({ action: "list" });
      if (current !== ticket.current) return;
      const profiles = list.profiles.filter(p => !p.isDefault && p.thisDevice);
      setPage({ ...list, profiles });
      if (!profiles.length) {
        setMessage("Set up or link your own profile first. Then give your cloud agent a separate profile.");
        return;
      }
      const target = id ?? (profiles.length === 1 ? profiles[0].id : undefined);
      if (!target) return;
      if (id && (page?.scope !== list.scope || !profiles.some(p => p.id === id &&
        page.profiles.some(old => old.id === id && old.name === p.name)))) {
        setMessage("Your profiles changed. Choose the agent again.");
        return;
      }
      const chosen = profiles.find(p => p.id === target);
      if (!chosen) return;
      const offers = (await inboxRequests(list.scope, target)).map(request =>
        ({ request, id: target, scope: list.scope, name: chosen.name }));
      if (current !== ticket.current) return;
      if (!offers.length) setMessage("No request yet. Ask your agent to open its inbox. If ten minutes passed and you haven’t sent an invite, ask it to refresh the request, then check again.");
      else if (offers.length === 1) select(offers[0]);
      else setChoices(offers);
    } catch (error) {
      if (current !== ticket.current) return;
      setPage(undefined);
      if (error instanceof NetworkAccessError) setMessage(error.message);
      else if (error instanceof NetworkConsentRequired) {
        setNeedsConsent(true);
        setMessage("Allow Clusters access in Guard Cloud to find your agent. Already allowed it? Check again.");
      } else setMessage("Couldn’t check requests. Try again in a moment.");
    } finally {
      if (current === ticket.current) setBusy(false);
    }
  }

  return <div className="my-3 space-y-2">
    <ActionButton variant={needsConsent ? "quiet" : "outline"} disabled={disabled || busy} onClick={() => void load()}>
      {busy && "Checking…"}
      {!busy && (page || needsConsent ? "Check again" : "Find my cloud agent")}
    </ActionButton>
    {page && page.profiles.length > 1 && <div className="flex flex-wrap gap-2">
      {page.profiles.map(p => <ActionButton key={p.id} variant="quiet" disabled={disabled || busy}
        onClick={() => void load(p.id)}><bdi>{p.name}</bdi></ActionButton>)}
    </div>}
    {message && <p className="text-sm" role="status">{message}</p>}
    {needsConsent && !disabled && <ConnectGuardCloudButton networkEnrollment
      label="Continue with Guard Cloud" onConnected={() => void load()} />}
    {choices.map((offer, i) => <ActionButton key={offer.request.relay_uaid} variant="outline"
      disabled={disabled || busy} onClick={() => select(offer)}>
      Review <bdi>{offer.name}</bdi> · Device {i + 1}
    </ActionButton>)}
  </div>;
}
