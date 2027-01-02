import { useState } from "react";
import type { AgentNetworkLocalStatus } from "./guard-api";
import { isDeviceRef } from "./network-choice-labels";

/** Decides when a Cluster page connects your apps instead of showing the conversation. */
export function useFirstConnect(
  route: string,
  status: AgentNetworkLocalStatus | null,
  network: NonNullable<AgentNetworkLocalStatus["local_networks"]>[number] | undefined,
  /** The agents in this Cluster, once they have been read. */
  roster: unknown[] | undefined,
) {
  const possible = !!network && !network.mls_epoch_update_required && status?.enrollment_auth === "cloud_dpop_v1" &&
    isDeviceRef(network.device_enrollment_ref) && !!status.startable_apps?.length;
  const [running, setRunning] = useState<string>();
  const [settled, setSettled] = useState<string>();
  const [emptyRoute, setEmptyRoute] = useState<string>();
  /** The page where someone asked to connect apps to a Cluster already in use. */
  const [wanted, setWanted] = useState<string>();
  // Reading the agents again, or failing to, doesn’t take the choices away.
  let confirmed = emptyRoute;
  if (roster) confirmed = roster.length ? undefined : route;
  if (confirmed !== emptyRoute) setEmptyRoute(confirmed);
  const busy = running === route;
  const empty = confirmed === route && settled !== route && !network?.context_recipients?.length;
  return {
    running: busy,
    connecting: busy || (possible && (wanted === route || empty)),
    connect: possible ? () => setWanted(route) : undefined,
    onStart: () => setRunning(route),
    onLeave: () => setRunning(undefined),
    /** Shows the ordinary page from now on. */
    settle: (page: string) => { setRunning(undefined); setWanted(undefined); setSettled(page); },
  };
}
