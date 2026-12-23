import { fetchExtensionDiscoveryApi } from "../guard-api";

/**
 * Which discovery contract answered the last placements read (BP-T140, PRD 6.10).
 *
 * v1 carries only `command.` and `mcp.` placements, forever. v2 also carries `browser.` and
 * `provider.` placements, and the daemon drops a namespace it does not know instead of failing the
 * snapshot. The dashboard asks v2 first and falls back to v1 while the hosted service serves no
 * ready v2 snapshot, so paid extension placements never vanish during the rollout. Render and event
 * calls go to the family the shown snapshot came from, because each family keeps its own snapshot.
 */
export type DiscoveryFamily = "v1" | "v2";

type DiscoveryFetch = typeof fetchExtensionDiscoveryApi;

let lastFamily: DiscoveryFamily = "v1";

export function discoveryFamily(): DiscoveryFamily {
  return lastFamily;
}

export function discoveryMeasurementPath(kind: "renders" | "events", family: DiscoveryFamily = lastFamily) {
  return family === "v2" ? (`/v1/discovery/extensions/v2/${kind}` as const) : (`/v1/discovery/extensions/${kind}` as const);
}

async function readyV2(response: Response): Promise<boolean> {
  if (!response.ok) return false;
  const body: unknown = await response.clone().json().catch(() => null);
  if (typeof body !== "object" || body === null) return false;
  const snapshot = (body as { snapshot?: { state?: unknown } }).snapshot;
  return snapshot?.state === "ready";
}

/**
 * Reads placements through v2, or through v1 when v2 has nothing ready. An opt-out answer from v2
 * is final: the device turned discovery off, and asking v1 would not change that.
 *
 * Only a read whose snapshot the page shows records its family. A read that only labels findings
 * passes `recordFamily: false`, so it never sends a shown snapshot's renders to the other family.
 */
export async function fetchDiscoveryPlacements(
  fetchApi: DiscoveryFetch = fetchExtensionDiscoveryApi,
  { recordFamily = true }: { recordFamily?: boolean } = {},
): Promise<Response> {
  try {
    const v2 = await fetchApi("/v1/discovery/extensions/v2/placements");
    if (v2.status === 403 || (await readyV2(v2))) {
      if (recordFamily) lastFamily = "v2";
      return v2;
    }
  } catch {
    // A daemon without the v2 family, or a failed v2 read, still serves v1.
  }
  const v1 = await fetchApi("/v1/discovery/extensions/placements");
  if (recordFamily) lastFamily = "v1";
  return v1;
}
