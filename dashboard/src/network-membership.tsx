import { ActionButton } from "./approval-center-primitives";
import type { AgentNetworkLocalStatus } from "./guard-api";
import { ClusterSecurity, keyStatus } from "./network-diagnostics";
import { NetworkInvitePanel, NetworkMembershipUpdatePanel } from "./network-pairing";
import { focusNetworkName } from "./network-start";

type LocalNetwork = NonNullable<AgentNetworkLocalStatus["local_networks"]>[number];

export function ClusterAccess({ showList, localNetworks, openNetwork, networkLabel, savedNetwork,
  selectedNetwork, statusUnavailable, refreshNetworkStatus, connectOwner, cloudSetup, showProfiles }: {
  showProfiles?: boolean;
  cloudSetup?: React.ReactNode;
  showList: boolean; localNetworks: LocalNetwork[]; openNetwork: (id: string) => void;
  networkLabel: (network: LocalNetwork) => string; savedNetwork?: LocalNetwork; selectedNetwork?: LocalNetwork;
  statusUnavailable: boolean; refreshNetworkStatus: () => Promise<boolean>; connectOwner?: () => void;
}) {
  return <>
    {showList && localNetworks.length > 0 ? (
      <ul aria-label="Local Clusters" className="mt-5 divide-y divide-brand-dark/15 border-y border-brand-dark/15">
        {localNetworks.map((network) => (
          <li key={network.network_id} className="flex flex-wrap items-center justify-between gap-x-4 py-3">
            <div className="min-w-0">
              <ActionButton variant="quiet" onClick={() => openNetwork(network.network_id)}>
                <bdi className="break-all whitespace-normal text-left">{networkLabel(network)}</bdi>
              </ActionButton>
            </div>
            <span className="px-3 py-1 text-sm text-slate-700">
              {network.can_invite ? "Owner" : "Member"}
              <span className="block font-medium text-amber-800">{keyStatus(network)}</span>
            </span>
          </li>
        ))}
      </ul>
    ) : null}
    {savedNetwork?.can_invite && (
      <div hidden={statusUnavailable} inert={statusUnavailable}>
        {cloudSetup && <div id="cluster-cloud-setup" className={showProfiles ? "" : "hidden [&:has(+details[open])]:block"}>{cloudSetup}</div>}
        <details key={savedNetwork.network_id} id="cluster-requests" className="mt-4 text-sm text-brand-dark">
          <summary className="cursor-pointer font-medium">Join requests</summary>
          <NetworkInvitePanel networkId={savedNetwork.network_id} epoch={savedNetwork.mls_epoch} name={networkLabel(savedNetwork)} onPrepared={refreshNetworkStatus}
            connectOwner={connectOwner} />
        </details>
      </div>
    )}
    {selectedNetwork && <ClusterSecurity key={selectedNetwork.network_id}
      network={selectedNetwork} onRekey={refreshNetworkStatus} />}
    {selectedNetwork && !selectedNetwork.can_invite ? (
      <>
        {selectedNetwork.mls_epoch_update_required && <p className="mt-4 text-sm text-slate-700" role="status">
          Ask the Cluster owner to refresh its keys before you send more context.
        </p>}
        <NetworkMembershipUpdatePanel key={selectedNetwork.network_id} networkId={selectedNetwork.network_id} epoch={selectedNetwork.mls_epoch}
          onApplied={refreshNetworkStatus} />
      </>
    ) : null}
  </>;
}

export function ClusterCreateForm({ name, setName, creating, createNetwork, cancel, join }: {
  name: string; setName: (name: string) => void; creating: boolean;
  createNetwork: () => Promise<void>; cancel: () => void; join: () => void;
}) {
  return (
    <form className="mt-3 sm:mt-5 sm:border-t border-brand-dark/15 sm:pt-5" onSubmit={(event) => {
      event.preventDefault();
      void createNetwork();
    }}>
      <label className="block text-sm font-semibold text-brand-dark" htmlFor="network-name">Cluster name</label>
      <input id="network-name" aria-describedby="network-start-hint" enterKeyHint="done" placeholder="Research team" value={name} maxLength={120}
        onChange={(event) => setName(event.target.value)} disabled={creating}
        className="mt-2 w-full max-w-md rounded-lg border border-brand-dark/25 bg-white px-3 py-2 text-brand-dark" ref={focusNetworkName} />
      <div className="mt-2 sm:mt-4 flex flex-wrap gap-3">
        <ActionButton variant="quiet" disabled={creating} onClick={cancel}>Cancel</ActionButton>
        <ActionButton className="bg-blue-700! hover:bg-blue-800!" type="submit" disabled={creating || !name.trim()}>
          {creating ? "Creating Cluster…" : "Create Cluster"}
        </ActionButton>
      </div>
      <p id="network-start-hint" className="mt-4 text-base leading-relaxed text-slate-700">Only this device will be connected. You can invite someone or add an agent later.</p>
      <div className="mt-6 flex flex-wrap items-center gap-1 border-t border-slate-200 pt-3 text-sm text-slate-700">
        Have an invite?
        <ActionButton type="button" variant="quiet" disabled={creating} onClick={join}>Join a Cluster</ActionButton>
      </div>
    </form>
  );
}
