// Compare what a person sees, keeping the original names and routing IDs intact.
export function ambiguousLabels(labels: Iterable<string>) {
  const key = (label: string) => label.normalize("NFKC").toLowerCase().replace(/\s+/g, " ").trim();
  const counts = new Map<string, number>();
  for (const label of labels) {
    const value = key(label);
    counts.set(value, (counts.get(value) ?? 0) + 1);
  }
  return (label: string) => (counts.get(key(label)) ?? 0) > 1;
}

type Destination = { network_id: string; display_name: string };

export function networkLabels(networks: Destination[]) {
  const ambiguous = ambiguousLabels(networks.map(n => n.display_name));
  return (n: Destination) => ambiguous(n.display_name) ? n.display_name + " · " + n.network_id : n.display_name;
}
