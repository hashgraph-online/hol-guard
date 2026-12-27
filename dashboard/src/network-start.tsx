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
  return <section className="grid items-center gap-4 py-3 sm:py-8 lg:grid-cols-2 lg:gap-8 lg:py-10" aria-labelledby="network-start">
    <div className="order-last mx-auto w-full max-w-[25rem]" aria-hidden="true">
      <svg viewBox="0 0 400 210" className="w-full text-brand-blue" fill="none" strokeLinejoin="round" strokeLinecap="round">
        <defs>
          <pattern id="network-dots" width="16" height="16" patternUnits="userSpaceOnUse">
            <circle cx="8" cy="8" r="1" fill="currentColor" opacity=".23" />
          </pattern>
          <path id="network-plate" d="M-69 -3 -7 -36 Q0 -40 7 -36 L69 -3 Q76 1 69 5 L7 38 Q0 42 -7 38 L-69 5 Q-76 1 -69 -3Z" />
        </defs>
        <path fill="url(#network-dots)" d="M0 0h400v210H0z" />
        <g stroke="currentColor" strokeWidth="2">
          <path d="M94 125h64q12 0 18-12l5-10" />
          <path strokeDasharray="3 7" d="M215 95l6-11q6-11 18-11h67" />
          <g transform="translate(87 123)">
            <use href="#network-plate" y="20" fill="currentColor" />
            <use href="#network-plate" y="10" fill="#c9dcff" />
            <use href="#network-plate" fill="white" />
            <g transform="translate(-26 -29) skewY(26)" fill="#eaf1ff">
              <rect width="52" height="35" rx="4" strokeWidth="3" />
              <path d="M-9 39h51l10-4H0z" fill="currentColor" />
              <path d="M19 21v-7m7 10V10m7 11v-7" strokeWidth="4" />
            </g>
          </g>
          <g transform="translate(309 65)" strokeDasharray="5 6">
            <use href="#network-plate" y="12" fill="#eaf1ff" />
            <use href="#network-plate" fill="white" />
            <path d="M-11 1h22M0-10v22" strokeDasharray="none" strokeWidth="3" />
          </g>
        </g>
        <g transform="translate(198 99)" fill="white" stroke="currentColor" strokeWidth="2">
          <circle r="20" />
          <path d="M-5 0v-5a5 5 0 0 1 10 0v5" />
          <rect x="-8" y="-2" width="16" height="12" rx="3" fill="currentColor" />
        </g>
      </svg>
    </div>
    <div>
      <h1 id="network-start" className="max-w-[17ch] text-balance text-2xl font-semibold tracking-tight text-brand-dark sm:text-4xl xl:text-5xl">Work together in Clusters</h1>
      <p className="mt-3 max-w-md text-base leading-relaxed text-slate-700">Create a private space for your agents and teammates, or join with an invite.</p>
      <div className="mt-5 flex flex-wrap items-center gap-2">
        <ActionButton className="bg-blue-700! hover:bg-blue-800!" onClick={() => navigate("/clusters/new")}>Create a Cluster</ActionButton>
        <ActionButton variant="quiet" onClick={() => navigate("/clusters/join")}>Join a Cluster</ActionButton>
      </div>
      <p className="mt-4 max-w-md text-sm leading-6 text-slate-600">Messages are encrypted end to end. The relay can see delivery details, but can’t read your messages.</p>
    </div>
  </section>;
}
