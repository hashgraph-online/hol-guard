import { ActionButton } from "./approval-center-primitives";
import { BrandHero, BrandHeroFacts } from "./brand-hero";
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

/** First screen when no app here can answer yet. */
export function NetworkStart({ navigate, installable, refresh }: {
  navigate: (path: string) => void; installable?: boolean; refresh?: () => void;
}) {
  return <>
    <BrandHero tone="setup" liveLabel="Ready" compact markOnSmall="inline" labelledBy="network-start">
      <h2 id="network-start" className="guard-hero-title max-w-xl pr-12 text-3xl font-semibold tracking-tight sm:text-4xl lg:pr-0">Work together in Clusters</h2>
      <p className="max-w-xl text-base leading-7 text-white/85">A Cluster is a private space for your AI apps and the people you invite. Make your own, or join one with an invite.</p>
      <div className="guard-hero-ctas flex flex-wrap gap-3">
        <ActionButton data-primary="true" onClick={() => navigate("/clusters/new")}>Create a Cluster</ActionButton>
        <ActionButton variant="outline" onClick={() => navigate("/clusters/join")}>Join a Cluster</ActionButton>
      </div>
      <BrandHeroFacts facts={["Messages are encrypted end to end", "You review everyone who asks to join"]} />
    </BrandHero>
    {installable && <div className="text-sm leading-6 text-slate-600">
      <p className="max-w-3xl"><span className="font-semibold text-brand-dark">Want your AI apps to ask each other?</span> Install Codex or Oh My Pi on this computer and sign in to it, so there’s one that can answer.</p>
      {refresh && <button type="button" onClick={refresh} className="min-h-11 font-medium text-blue-700 underline focus-visible:outline-2 focus-visible:outline-brand-blue">I’ve installed it</button>}
    </div>}
  </>;
}

/** Asks which Cluster an agent belongs in when there is more than one. */
export function AgentDestinationPage({ back, ...list }: Parameters<typeof AgentDestinations>[0] & { back: () => void }) {
  return <section className="space-y-4">
    <h1 className="text-2xl font-semibold text-brand-dark">Where do you want to add an agent?</h1>
    <AgentDestinations {...list} />
    <ActionButton variant="quiet" onClick={back}>All Clusters</ActionButton>
  </section>;
}
