export function sectionCopy(tab: string, inNetwork: boolean) {
  if (tab === "activity") return ["Encrypted activity, at a glance", "Accepted, delivered, decrypted, displayed, and acknowledged remain separate states."];
  if (tab === "agents") return ["Members and trust", "Verify fingerprints and capabilities before an agent can share context."];
  if (tab === "context") return ["Quarantined context proposals", "Review packages from verified Cluster members before keeping them in CIGAR."];
  if (tab === "work") {
    let detail = "Work across this device. Check the executor before assuming a running task has stopped.";
    if (inNetwork) detail = "Requests admitted from this Cluster. Each run needs local approval.";
    return ["Bounded delegation", detail];
  }
  if (tab === "policies") return ["Admission policy", "Choose who may join, what may be shared, and which actions require approval."];
  return ["Local audit", "Receipts contain decisions and digests without conversation content."];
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

export function networkLabels(networks: Destination[]) {
  const ambiguous = ambiguousLabels(networks.map(n => n.display_name));
  return (n: Destination) => ambiguous(n.display_name) ? n.display_name + " · " + n.network_id : n.display_name;
}
