import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { orderProviders, ProviderListView } from "../integrations/integrations-workspace";
import type { ProviderSummary } from "../integrations/provider-integrations-api";
import { discoveryFamily, discoveryMeasurementPath, fetchDiscoveryPlacements } from "./discovery-family";
import type { DiscoveryPlacement } from "./extensions-discover-model";
import {
  isProviderPlacement,
  joinProviderPlacements,
  leasedProviderIds,
  liveProviderPlacementIds,
  nextLabelChange,
  nextPlacementEnd,
  resetSharedLivePlacements,
  sharedLivePlacements,
  sharedLiveRead,
  shelfCells,
  sponsoredProviderIds,
} from "./provider-placements";
import { ProviderSpotlightCard } from "./provider-spotlight-card";

const NOW = Date.parse("2026-11-29T12:00:00Z");
const LATER = "2026-11-29T13:00:00Z";
const EARLIER = "2026-11-29T11:00:00Z";

function placement(extensionId: string, product: DiscoveryPlacement["product"], endsAt = LATER): DiscoveryPlacement {
  return {
    publicPlacementId: `pp-${extensionId}-${product}`,
    extensionId,
    product,
    slotIndex: 0,
    windowIndex: null,
    startsAt: "2026-11-29T00:00:00Z",
    endsAt,
    creativeVersion: "cv-1",
    creative: { headline: "Checks pages before your agent opens them", body: "Example body", brandName: "Example Sponsor" },
  };
}

function provider(id: string, name: string): ProviderSummary {
  return { id, name, summary: "Fixture origin reputation", verified: false, fixture: false, state: "not_connected", capabilities: ["browser.origin-reputation"] };
}

const SHIELD = provider("provider.example-shield", "Example Shield");
const LENS = provider("provider.example-lens", "Example Lens");

// Only `provider.` ids with a valid shape are provider placements.
assert.equal(isProviderPlacement(placement("provider.example-shield", "sponsored")), true);
assert.equal(isProviderPlacement(placement("command.git", "sponsored")), false);
assert.equal(isProviderPlacement(placement("provider.Bad_Id", "sponsored")), false);

// The join keeps live placements for providers this Guard ships, featured first, one per provider.
{
  const cards = joinProviderPlacements(
    [
      placement("provider.example-lens", "sponsored"),
      placement("provider.example-shield", "sponsored"),
      placement("provider.example-shield", "always"),
      placement("provider.unknown-vendor", "always"),
      placement("provider.example-lens", "time_slot", EARLIER),
      placement("command.git", "always"),
    ],
    [SHIELD, LENS],
    NOW,
  );
  assert.deepEqual(
    cards.map((card) => [card.provider.id, card.placement.product, card.featured]),
    [
      ["provider.example-shield", "always", true],
      ["provider.example-lens", "sponsored", false],
    ],
  );
  assert.deepEqual([...sponsoredProviderIds(cards)].sort(), ["provider.example-lens", "provider.example-shield"]);
}

// With discovery off there are no placements, so nothing is labeled and nothing reorders.
assert.deepEqual(joinProviderPlacements([], [SHIELD, LENS], NOW), []);
assert.deepEqual(orderProviders([SHIELD, LENS], new Set()), [SHIELD, LENS]);
assert.deepEqual(orderProviders([SHIELD, LENS], new Set([LENS.id])), [LENS, SHIELD]);

// The shelf keeps bought extension cells, then provider placements, then organic cards.
{
  const paid = { id: "paid", placement: {} };
  const organic = [{ id: "a", placement: null }, { id: "b", placement: null }];
  const providerCard = joinProviderPlacements([placement(SHIELD.id, "always")], [SHIELD], NOW);
  const cells = shelfCells([paid, ...organic], providerCard, 3);
  assert.deepEqual(
    cells.map((cell) => (cell.kind === "provider" ? cell.card.provider.id : cell.card.id)),
    ["paid", SHIELD.id, "a"],
  );
  assert.equal(shelfCells(organic, [], 3).length, 2);
}

// The Integrations list labels a sponsored provider only when a live placement names it.
{
  const labeled = renderToStaticMarkup(createElement(ProviderListView, { providers: [SHIELD, LENS], sponsoredIds: new Set([LENS.id]) }));
  assert.equal((labeled.match(/data-sponsored-label/g) ?? []).length, 1);
  assert.ok(labeled.indexOf("Example Lens") < labeled.indexOf("Example Shield"));
  const plain = renderToStaticMarkup(createElement(ProviderListView, { providers: [SHIELD, LENS] }));
  assert.equal(plain.includes("data-sponsored-label"), false);
  assert.ok(plain.indexOf("Example Shield") < plain.indexOf("Example Lens"));
}

// A provider card on the shelf is labeled and links to the provider page. It has no connect control.
{
  const [card] = joinProviderPlacements([placement(SHIELD.id, "sponsored")], [SHIELD], NOW);
  const html = renderToStaticMarkup(createElement(ProviderSpotlightCard, { card, snapshotId: null }));
  assert.ok(html.includes("data-sponsored-label"));
  assert.ok(html.includes("Sponsored"));
  assert.ok(html.includes('href="/extensions/provider.example-shield"'));
  assert.ok(html.includes("View integration"));
  assert.equal(/<button|<input|<form/.test(html), false);
}

// Placements are read through v2, with v1 as the fallback while v2 has nothing ready.
async function familyChecks() {
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });
  const ready = { snapshot: { state: "ready" } };
  const asked: string[] = [];
  const answering = (answers: Record<string, Response | Error>) => async (input: RequestInfo) => {
    asked.push(String(input));
    const answer = answers[String(input)];
    if (answer instanceof Error) throw answer;
    return answer.clone();
  };
  const V2 = "/v1/discovery/extensions/v2/placements";
  const V1 = "/v1/discovery/extensions/placements";

  await fetchDiscoveryPlacements(answering({ [V2]: json(200, ready), [V1]: json(200, ready) }));
  assert.deepEqual(asked.splice(0), [V2]);
  assert.equal(discoveryFamily(), "v2");
  assert.equal(discoveryMeasurementPath("renders"), "/v1/discovery/extensions/v2/renders");

  await fetchDiscoveryPlacements(answering({ [V2]: json(200, { snapshot: { state: "unavailable" } }), [V1]: json(200, ready) }));
  assert.deepEqual(asked.splice(0), [V2, V1]);
  assert.equal(discoveryFamily(), "v1");
  assert.equal(discoveryMeasurementPath("events"), "/v1/discovery/extensions/events");

  // A read that only labels findings leaves the shown snapshot's family alone.
  await fetchDiscoveryPlacements(answering({ [V2]: json(200, ready), [V1]: json(200, ready) }), { recordFamily: false });
  assert.deepEqual(asked.splice(0), [V2]);
  assert.equal(discoveryFamily(), "v1");

  await fetchDiscoveryPlacements(answering({ [V2]: json(503, { error: "unavailable" }), [V1]: json(200, ready) }));
  assert.deepEqual(asked.splice(0), [V2, V1]);

  await fetchDiscoveryPlacements(answering({ [V2]: new Error("offline"), [V1]: json(200, ready) }));
  assert.deepEqual(asked.splice(0), [V2, V1]);

  // An opt-out from v2 is final.
  const optOut = await fetchDiscoveryPlacements(answering({ [V2]: json(403, { error: "opt_out" }), [V1]: json(200, ready) }));
  assert.equal(optOut.status, 403);
  assert.deepEqual(asked.splice(0), [V2]);
}

await familyChecks();

// A finding row's Sponsor label (BP-T142) comes from live provider placements only.
assert.deepEqual(
  [...liveProviderPlacementIds([placement(SHIELD.id, "sponsored"), placement(LENS.id, "always", EARLIER), placement("command.git", "always")], NOW)],
  [SHIELD.id],
);

// The label drops when the earliest live provider placement ends, not at the next read.
{
  const SOON = "2026-11-29T12:00:05Z";
  const ends = [placement(SHIELD.id, "sponsored"), placement(LENS.id, "always", SOON), placement("command.git", "always", SOON)];
  assert.equal(nextPlacementEnd(ends, NOW), Date.parse(SOON));
  assert.equal(nextPlacementEnd(ends, Date.parse(SOON)), Date.parse(LATER));
  assert.deepEqual(liveProviderPlacementIds(ends, Date.parse(SOON)), new Set([SHIELD.id]));
  assert.equal(nextPlacementEnd([placement(LENS.id, "always", EARLIER)], NOW), null);
}

async function sponsorReadChecks() {
  const projection = (snapshot: Record<string, unknown>, policyAllowed = true) =>
    new Response(JSON.stringify({ policyAllowed, remainingLeaseMs: 30_000, snapshot: { snapshotId: "s-1", enabled: true, state: "ready", placements: [], ...snapshot } }));
  let reads = 0;
  const reading = (response: () => Response) => async () => {
    reads += 1;
    return response();
  };
  const live = [placement(SHIELD.id, "sponsored")];

  resetSharedLivePlacements();
  const ready = await sharedLivePlacements(NOW, reading(() => projection({ placements: live })));
  assert.deepEqual(liveProviderPlacementIds(ready, NOW), new Set([SHIELD.id]));
  await sharedLivePlacements(NOW + 1_000, reading(() => projection({ placements: [] })));
  assert.equal(reads, 1, "one read answers every card for the lease");

  // A read never answers past its snapshot lease, even inside the 30-second bound.
  resetSharedLivePlacements();
  const leased = () =>
    new Response(JSON.stringify({ policyAllowed: true, remainingLeaseMs: 1_000, snapshot: { snapshotId: "s-2", enabled: true, state: "ready", placements: live } }));
  assert.equal((await sharedLivePlacements(NOW, reading(leased))).length, 1);
  assert.deepEqual(await sharedLivePlacements(NOW + 1_000, reading(leased)), [], "the lease ended");

  // The hook holds the lease end and drops every label when it passes, before the next 30-second read.
  resetSharedLivePlacements();
  const read = await sharedLiveRead(NOW, reading(leased));
  assert.equal(read.leaseEndsAt, NOW + 1_000);
  assert.equal(nextLabelChange(read.placements, NOW, read.leaseEndsAt), NOW + 1_000, "the lease ends before the placement");
  assert.deepEqual(leasedProviderIds(read.placements, NOW + 999, read.leaseEndsAt), new Set([SHIELD.id]));
  assert.deepEqual(leasedProviderIds(read.placements, NOW + 1_000, read.leaseEndsAt), new Set(), "no label past the lease");
  assert.equal(nextLabelChange(read.placements, NOW + 1_000, read.leaseEndsAt), null);

  for (const off of [
    () => projection({ placements: live, enabled: false }),
    () => projection({ placements: live, state: "unavailable" }),
    () => projection({ placements: live }, false),
    () => new Response(JSON.stringify({ error: "opt_out" }), { status: 403 }),
    () => {
      throw new Error("offline");
    },
  ]) {
    resetSharedLivePlacements();
    assert.deepEqual(await sharedLivePlacements(NOW, reading(off)), [], "discovery off or unavailable labels nothing");
  }
  resetSharedLivePlacements();
}

await sponsorReadChecks();
console.log("provider placements: ok");
