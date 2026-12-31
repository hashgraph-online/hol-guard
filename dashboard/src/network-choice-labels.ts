export function workNameProblem(name: string) {
  if (name.trim().length > 80) return "Shorten your work name to 80 characters or fewer.";
  if (/[\p{Cc}\p{Bidi_Control}]/u.test(name.trim())) return "Retype your name without hidden formatting or control characters.";
  return "";
}

export function isDeviceRef(ref?: string | null): ref is string {
  return typeof ref === "string" && /^device:[a-f0-9]{64}$/.test(ref);
}

export function sectionCopy(tab: string, inNetwork: boolean) {
  if (tab === "activity") return ["Encrypted activity, at a glance", "Accepted, delivered, decrypted, displayed, and acknowledged remain separate states."];
  if (tab === "agents") return ["Your agents", "Choose an app or manage the agents you’ve added."];
  if (tab === "context") return ["Shared context", "Review what others shared before saving it on this device."];
  if (tab === "work") {
    let detail = "Work across this device. Check the executor before assuming a running task has stopped.";
    if (inNetwork) detail = "You decide which requests can run on this device.";
    return ["Work requests", detail];
  }
  if (tab === "policies") return ["Admission policy", "Choose who may join, what may be shared, and which actions require approval."];
  return ["Decisions on this device", "History covers all your Clusters on this device. Use references to match decisions about the same agent or shared note. Message contents stay private."];
}

// Compare what a person sees, keeping the original names and routing IDs intact.
export function ambiguousLabels(labels: Iterable<string>) {
  const key = (label: string) => label.normalize("NFKC").toLowerCase().replace(/\s+/g, " ").trim();
  const counts = new Map<string, number>();
  for (const label of labels) {
    const value = key(label);
    counts.set(value, (counts.get(value) ?? 0) + 1);
  }
  const repeated = (value: string) => (counts.get(value) ?? 0) > 1;
  return (label: string) => {
    const value = key(label);
    // A name can itself look like another choice with its ID appended.
    for (let i = value.indexOf(" · "); i >= 0; i = value.indexOf(" · ", i + 1)) {
      if (repeated(value.slice(0, i))) return true;
    }
    return repeated(value);
  };
}

type Profile = { id: string; name: string };

export function profileLabels(profiles: Profile[] = []) {
  const ambiguous = ambiguousLabels(profiles.map(p => p.name));
  const sharedPrefix = ambiguousLabels(profiles.map(p => p.id.slice(0, 8)));
  return (profile: Profile) => {
    const short = profile.id.slice(0, 8);
    return ambiguous(profile.name) ? profile.name + " · " + (sharedPrefix(short) ? profile.id : short) : profile.name;
  };
}

type Destination = { network_id: string; display_name: string };

// Local invitation names are for display only. Use the full address if two choices look alike.
export function recipientLabels(recipients: { key_id: string; uaid: string; local_label?: string }[]) {
  const ambiguous = ambiguousLabels(recipients.map(r => r.local_label || r.uaid));
  return (key: unknown, address?: string) => {
    const peer = recipients.find(r => r.key_id === key && (!address || r.uaid === address));
    if (!peer?.local_label) return address ?? String(key ?? "");
    return ambiguous(peer.local_label) ? peer.local_label + " · " + peer.uaid : peer.local_label;
  };
}

export function networkLabels(networks: Destination[]) {
  const ambiguous = ambiguousLabels(networks.map(n => n.display_name));
  const code = (id: string) => /^network-[a-f0-9]{32}$/.test(id) ? id.slice(-6) : id;
  const sharedCode = ambiguousLabels(networks.map(n => code(n.network_id)));
  return ({ display_name, network_id }: Destination) => {
    if (!ambiguous(display_name)) return display_name;
    const short = code(network_id);
    return display_name + " · " + (sharedCode(short) ? network_id : short);
  };
}
