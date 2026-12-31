import { ActionButton } from "./approval-center-primitives";
import type { AgentNetworkLocalStatus } from "./guard-api";
import { isDeviceRef, networkLabels } from "./network-choice-labels";

export function agentDestinations(status?: AgentNetworkLocalStatus | null) {
  if (!status?.enabled || status.recovery_required || status.enrollment_auth !== "cloud_dpop_v1") return [];
  return (status.local_networks ?? []).filter(n =>
    !n.mls_epoch_update_required && isDeviceRef(n.device_enrollment_ref));
}

export function AgentDestinations({ status, open }: {
  status?: AgentNetworkLocalStatus | null;
  open: (path: string) => void;
}) {
  const destinations = agentDestinations(status);
  if (!destinations.length) return null;
  const label = networkLabels(status?.local_networks ?? []);
  return <div className="mt-4 flex flex-wrap gap-2">
    {destinations.map(n => <ActionButton key={n.network_id} type="button"
      onClick={() => open(`/clusters/${encodeURIComponent(n.network_id)}`)}
      variant={destinations.length === 1 ? "primary" : "outline"}>
      <span className="whitespace-normal break-all text-left">Add an agent to <bdi>{label(n)}</bdi></span>
    </ActionButton>)}
  </div>;
}

// Let the new label reach the accessibility tree before moving focus.
export function focusNetworkName(node: HTMLElement | null) {
  if (!node) return;
  return focusAfterRender(node, document.body);
}

export function focusAfterRender(node: HTMLElement, previous: Element | null, done?: () => void) {
  // An Add button can receive focus and then disable itself during the save,
  // leaving focus back on the body before the timer fires.
  let moved = false;
  const onFocus = () => { moved = true; };
  document.addEventListener("focusin", onFocus, { once: true });
  const timer = window.setTimeout(() => {
    document.removeEventListener("focusin", onFocus);
    // Hiding the overview keeps the draft mounted but can blur its button
    // after the picker has rendered. Respect any focus the user chose.
    const blurred = document.activeElement === document.body &&
      previous instanceof HTMLElement && !previous.getClientRects().length;
    if (!moved && node.isConnected && (document.activeElement === previous || blurred)) node.focus();
    done?.();
  }, 120);
  return () => {
    window.clearTimeout(timer);
    document.removeEventListener("focusin", onFocus);
  };
}
export function focusSetupError(node: HTMLParagraphElement | null) {
  if (node && document.activeElement === document.body) node.focus();
}

export function NetworkStart({ navigate }: { navigate: (path: string) => void }) {
  return <section aria-labelledby="network-start" className="grid gap-8 rounded-2xl bg-surface-1 p-5 sm:p-8 lg:grid-cols-[minmax(0,1fr)_minmax(0,24rem)] lg:gap-12">
    <div>
      <h2 id="network-start" className="text-balance text-2xl font-semibold tracking-tight text-brand-dark">Work together in Clusters</h2>
      <p className="mt-2 max-w-md text-sm leading-6 text-slate-700">Create a private space for your agents and teammates, or join with an invite.</p>
      <div className="mt-6 flex flex-wrap items-center gap-2">
        <ActionButton onClick={() => navigate("/clusters/new")}>Create a Cluster</ActionButton>
        <ActionButton variant="outline" onClick={() => navigate("/clusters/join")}>Join a Cluster</ActionButton>
      </div>
      <p className="mt-6 max-w-md text-sm leading-6 text-slate-600">Messages are encrypted end to end. The relay can see delivery details, but can’t read your messages.</p>
    </div>
    <ol className="list-none divide-y divide-brand-dark/10 self-center text-sm leading-6">
      {steps.map(([title, detail], index) => <li key={title} className="flex gap-4 py-4 first:pt-0 last:pb-0">
        <span aria-hidden="true" className="grid size-7 shrink-0 place-items-center rounded-full border border-brand-dark/20 bg-white font-semibold text-brand-dark">{index + 1}</span>
        <div><p className="font-semibold text-brand-dark">{title}</p><p className="text-slate-600">{detail}</p></div>
      </li>)}
    </ol>
  </section>;
}

const steps = [
  ["Name your Cluster", "It starts with only this device."],
  ["Invite someone or another computer", "You review each request before anyone joins."],
  ["Add an agent", "Choose an app and the projects it may use."],
] as const;
