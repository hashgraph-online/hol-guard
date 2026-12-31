import type { ReactNode, Ref } from "react";
import { HiMiniArrowLeft, HiMiniChevronDown } from "react-icons/hi2";
import { ActionButton, Badge } from "./approval-center-primitives";

export type ClusterTab = "swarm" | "activity" | "agents" | "context" | "work" | "access" | "audit";

const clusterTabs: readonly (readonly [ClusterTab, string])[] = [
  ["swarm", "Overview"], ["agents", "Agents"], ["context", "Context"], ["work", "Work"], ["access", "Access"],
];
const deviceTabs: readonly (readonly [ClusterTab, string])[] = [
  ["activity", "Your Clusters"], ["agents", "Agents"], ["work", "Work"], ["audit", "History"],
];

export function BackToClusters({ open }: { open: () => void }) {
  return <button type="button" onClick={open}
    className="-ml-1 inline-flex min-h-11 items-center gap-1.5 rounded-lg px-1 text-sm font-medium text-slate-600 hover:text-brand-dark focus-visible:outline-2 focus-visible:outline-brand-blue">
    <HiMiniArrowLeft aria-hidden="true" className="size-4" />All Clusters
  </button>;
}

export function ClusterHeader({ title, description, back, actions }: {
  title: string; description?: string; back?: () => void; actions?: ReactNode;
}) {
  return <header>
    {back && <BackToClusters open={back} />}
    <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-4">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <h1 className="min-w-0 text-2xl font-semibold tracking-tight text-brand-dark [overflow-wrap:anywhere]"><bdi>{title}</bdi></h1>
          <Badge tone="default">Alpha</Badge>
        </div>
        {description && <p className="mt-1 max-w-2xl text-sm leading-6 text-slate-600">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  </header>;
}

// Wrap instead of scrolling so every section stays reachable at large text sizes.
export function ClusterTabs({ scoped, active, name, tabRef, open }: {
  scoped: boolean; active: ClusterTab; name?: string;
  tabRef: (tab: ClusterTab) => Ref<HTMLButtonElement> | undefined;
  open: (tab: ClusterTab) => void;
}) {
  return <nav aria-label="Cluster sections" className="flex flex-wrap gap-x-1 border-b border-brand-dark/10 sm:gap-x-3">
    {(scoped ? clusterTabs : deviceTabs).map(([tab, label]) => <button key={tab} type="button" ref={tabRef(tab)}
      aria-label={tab === "swarm" && name ? `Overview · ${name}` : undefined}
      aria-current={active === tab ? "page" : undefined} onClick={() => open(tab)}
      className={`-mb-px min-h-11 whitespace-nowrap border-b-2 px-2 text-sm font-medium transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-brand-blue ${
        active === tab ? "border-brand-blue text-brand-dark" : "border-transparent text-slate-600 hover:text-brand-dark"}`}>
      {label}
    </button>)}
  </nav>;
}

// One place for results and failures, directly above the section they affect.
export function ClusterNotices({ message, recovering, unavailable, retry }: {
  message: string | null; recovering: boolean; unavailable: boolean; retry: () => void;
}) {
  const box = "rounded-lg bg-surface-2 px-4 py-3 text-sm leading-6 text-brand-dark";
  return <>
    {message && <p role="status" className={box}>{message}</p>}
    {recovering && !unavailable && <p role="status" className={box}>Recover the local keys before opening a Cluster.</p>}
    {unavailable && <div className={`${box} flex flex-wrap items-center justify-between gap-x-4 gap-y-2`}>
      <p role="status">Guard could not refresh local Clusters.</p>
      <ActionButton variant="outline" onClick={retry}>Retry</ActionButton>
    </div>}
  </>;
}

// The summary for a row inside a <details className="group/row">.
export function RowSummary({ title, detail }: { title: string; detail: string }) {
  return <summary className="flex min-h-16 cursor-pointer list-none items-center gap-4 py-3 focus-visible:outline-2 focus-visible:outline-brand-blue [&::-webkit-details-marker]:hidden">
    <span className="min-w-0 flex-1">
      <span className="block font-semibold">{title}</span>
      <span className="block leading-6 text-slate-600">{detail}</span>
    </span>
    <HiMiniChevronDown aria-hidden="true" className="size-5 shrink-0 text-slate-400 transition-transform duration-150 group-open/row:rotate-180 motion-reduce:transition-none" />
  </summary>;
}
