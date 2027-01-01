import { HiMiniChevronRight } from "react-icons/hi2";
import { ActionButton } from "./approval-center-primitives";
import type { AgentNetworkLocalStatus } from "./guard-api";
import { ClusterSecurity, keyStatus } from "./network-diagnostics";
import { NetworkInvitePanel, NetworkMembershipUpdatePanel } from "./network-pairing";
import { RowSummary } from "./network-page";
import { focusNetworkName } from "./network-start";

type LocalNetwork = NonNullable<AgentNetworkLocalStatus["local_networks"]>[number];

export function ClusterList({ networks, open, label }: {
  networks: LocalNetwork[]; open: (id: string) => void; label: (network: LocalNetwork) => string;
}) {
  if (!networks.length) return null;
  return <ul aria-label="Local Clusters" className="divide-y divide-brand-dark/10 border-b border-brand-dark/10">
    {networks.map(network => {
      const keys = keyStatus(network);
      return <li key={network.network_id} className="group relative flex min-h-16 items-center gap-4 px-2 py-3 transition-colors duration-150 hover:bg-surface-1 sm:px-3">
        <div className="min-w-0 flex-1">
          <button type="button" onClick={() => open(network.network_id)}
            className="block max-w-full text-left text-base font-semibold text-brand-dark after:absolute after:inset-0 after:rounded-lg focus-visible:outline-none focus-visible:after:outline-2 focus-visible:after:outline-brand-blue">
            <bdi className="[overflow-wrap:anywhere]">{label(network)}</bdi>
          </button>
          {keys && <p className="mt-0.5 text-sm text-amber-800">{keys}</p>}
        </div>
        <span className="text-sm text-slate-600">{network.can_invite ? "Owner" : "Member"}</span>
        <HiMiniChevronRight aria-hidden="true" className="size-5 shrink-0 text-slate-400 transition-colors duration-150 group-hover:text-brand-dark" />
      </li>;
    })}
  </ul>;
}

export function ClusterListSkeleton() {
  return <div>
    <p role="status" className="sr-only">Checking your Clusters…</p>
    <div aria-hidden="true" className="divide-y divide-brand-dark/10 border-b border-brand-dark/10 motion-safe:animate-pulse">
      {["w-40", "w-56", "w-32"].map(width => <div key={width} className="flex min-h-16 items-center px-3">
        <div className={`h-4 rounded bg-surface-2 ${width}`} />
      </div>)}
    </div>
  </div>;
}

// The device profile stays mounted here for both Access and Agents, so moving
// between them keeps an unfinished setup.
export function ClusterAccess({ networkLabel, savedNetwork,
  selectedNetwork, statusUnavailable, refreshNetworkStatus, connectOwner, cloudSetup, only }: {
  only?: "profiles";
  cloudSetup?: React.ReactNode;
  networkLabel: (network: LocalNetwork) => string; savedNetwork?: LocalNetwork; selectedNetwork?: LocalNetwork;
  statusUnavailable: boolean; refreshNetworkStatus: () => Promise<boolean>; connectOwner?: () => void;
}) {
  return <>
    {savedNetwork?.can_invite && (
      <div hidden={statusUnavailable} inert={statusUnavailable}>
        {cloudSetup && <div id="cluster-cloud-setup" className={only ? "" : "mb-6 hidden [&:has(+details[open])]:block"}>{cloudSetup}</div>}
        <details key={savedNetwork.network_id} id="cluster-requests" hidden={!!only} className="group/row border-b border-brand-dark/10 text-sm text-brand-dark [&[open]]:pb-5">
          <RowSummary title="Join requests" detail="Review who is asking to join and send their invite." />
          <NetworkInvitePanel networkId={savedNetwork.network_id} epoch={savedNetwork.mls_epoch} name={networkLabel(savedNetwork)} onPrepared={refreshNetworkStatus}
            connectOwner={connectOwner} />
        </details>
      </div>
    )}
    <div hidden={!!only}>
    {selectedNetwork && <ClusterSecurity key={selectedNetwork.network_id}
      network={selectedNetwork} onRekey={refreshNetworkStatus} />}
    {selectedNetwork && !selectedNetwork.can_invite ? (
      <>
        {selectedNetwork.mls_epoch_update_required && <p className="pb-4 text-sm leading-6 text-slate-700" role="status">
          Ask the Cluster owner to refresh its keys before you send more context.
        </p>}
        <NetworkMembershipUpdatePanel key={selectedNetwork.network_id} networkId={selectedNetwork.network_id} epoch={selectedNetwork.mls_epoch}
          onApplied={refreshNetworkStatus} />
      </>
    ) : null}
    </div>
  </>;
}

export function ClusterCreateForm({ name, setName, creating, createNetwork, cancel, join }: {
  name: string; setName: (name: string) => void; creating: boolean;
  createNetwork: () => Promise<void>; cancel: () => void; join: () => void;
}) {
  return (
    <form className="space-y-4" onSubmit={(event) => {
      event.preventDefault();
      void createNetwork();
    }}>
      <div><label className="block text-sm font-semibold text-brand-dark" htmlFor="network-name">Cluster name</label>
      <input id="network-name" aria-describedby="network-start-hint" enterKeyHint="done" placeholder="Research team" value={name} maxLength={120}
        onChange={(event) => setName(event.target.value)} disabled={creating}
        className="mt-2 block min-h-11 w-full max-w-md rounded-lg border border-brand-dark/25 bg-white px-3 text-base text-brand-dark" ref={focusNetworkName} /></div>
      <div className="flex flex-wrap gap-2">
        <ActionButton type="submit" disabled={creating || !name.trim()}>
          {creating ? "Creating Cluster…" : "Create Cluster"}
        </ActionButton>
        <ActionButton variant="quiet" disabled={creating} onClick={cancel}>Cancel</ActionButton>
      </div>
      {/* Below the buttons so a phone keyboard doesn’t cover them. */}
      <p id="network-start-hint" className="text-sm leading-6 text-slate-600">Only this device will be connected. You can invite someone or add an agent later.</p>
      <div className="flex flex-wrap items-center gap-1 border-t border-brand-dark/10 pt-3 text-sm text-slate-700">
        Have an invite?
        <ActionButton type="button" variant="quiet" disabled={creating} onClick={join}>Join a Cluster</ActionButton>
      </div>
    </form>
  );
}
