import { useState } from "react";
import type { AgentNetworkLocalStatus } from "./guard-api";
import { isDeviceRef } from "./network-choice-labels";

/** Decides when a Cluster page asks its first question instead of showing the conversation. */
export function useFirstQuestion(
  route: string,
  status: AgentNetworkLocalStatus | null,
  network: NonNullable<AgentNetworkLocalStatus["local_networks"]>[number] | undefined,
  /** The agents in this Cluster, once they have been read. */
  roster: unknown[] | undefined,
) {
  const possible = !!network && !network.mls_epoch_update_required && !network.context_recipients?.length &&
    status?.enrollment_auth === "cloud_dpop_v1" && isDeviceRef(network.device_enrollment_ref) && !!status.startable_apps?.length;
  const [running, setRunning] = useState<string>();
  const [settled, setSettled] = useState<string>();
  const [emptyRoute, setEmptyRoute] = useState<string>();
  // Reading the agents again, or failing to, doesn’t take away a half-typed question.
  let confirmed = emptyRoute;
  if (roster) confirmed = roster.length ? undefined : route;
  if (confirmed !== emptyRoute) setEmptyRoute(confirmed);
  const busy = running === route;
  return {
    running: busy,
    asking: busy || (possible && confirmed === route && settled !== route),
    onStart: () => setRunning(route),
    onLeave: () => setRunning(undefined),
    /** Shows the ordinary conversation on that page from now on. */
    settle: (page: string) => { setRunning(undefined); setSettled(page); },
  };
}
