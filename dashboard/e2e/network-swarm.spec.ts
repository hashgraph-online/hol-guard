import { expect, test } from "@playwright/test";
import { openEnabledNetworks } from "./network-settings-fixture";

for (const count of [0, 1, 8, 100]) {
  test(`Cluster overview inspects ${count} agents without sending or loading individual records`, async ({ page }) => {
    await openEnabledNetworks(page);
    await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
      enabled: true, networks: 1, local_networks: [{ network_id: "team", display_name: "Team", mls_epoch: 2 }],
    } }));
    let reads = 0;
    let removed = false;
    let pending = false;
    function pairingState(index: number) {
      if (removed && index === count - 1) return "revoked";
      if (index % 2) return "paused";
      return pending ? "pending_pairing" : "paired";
    }
    await page.route("**/v1/agent-network/agents", route => {
      reads++;
      return route.fulfill({ json: {
        items: Array.from({ length: count }, (_, i) => ({
          network_id: "team", agent_id: "member-" + i,
          display_name: i === 7 ? "W".repeat(120) : "Planner",
          provider: "api", fingerprint_prefix: "key-" + i,
          state: pairingState(i),
          capability_state: pending ? "pending" : "verified",
        })),
      } });
    });
    const writes: string[] = [];
    page.on("request", req => {
      if (req.method() !== "GET" && /\/v1\/(swarm|agent-network)/.test(req.url())) writes.push(req.url());
    });
    await page.getByText("Browse Clusters", { exact: true }).click();
    await page.getByRole("button", { name: "Team", exact: true }).click();
    const swarm = page.getByRole("region", { name: "Cluster overview" });
    const list = swarm.getByRole("list", { name: "Cluster agents" });
    if (!count) {
      await expect(swarm.getByRole("heading", { name: "No agents yet" })).toBeVisible();
      const empty = swarm.getByRole("status").filter({ hasText: "No agents yet" });
      await expect(empty).toContainText("Team.");
      expect(await empty.ariaSnapshot()).toContain("Team.");
      await expect(page.getByRole("button", { name: "Overview · Team", exact: true })).toBeFocused();
      await expect(list).toHaveCount(0);
    } else {
      const rows = list.getByRole("listitem");
      await expect(rows).toHaveCount(count);
      const id = "member-" + (count - 1);
      for (const width of [1280, 375]) {
        await page.setViewportSize({ width, height: 812 });
        await expect.poll(() => swarm.evaluate(node => {
          const bounds = node.getBoundingClientRect();
          return bounds.right <= window.innerWidth && bounds.width >= 260 && node.scrollWidth <= node.clientWidth;
        })).toBe(true);
        if (count === 1) await swarm.screenshot({ path: test.info().outputPath(`connection-${width}.png`), animations: "disabled" });
      }
      const last = rows.last();
      await expect(last).toContainText(count === 8 ? "W".repeat(120) : "Planner");
      const name = last.getByText(count === 8 ? "W".repeat(120) : /^Planner/);
      // Only repeated names need an ID to tell them apart.
      if (count === 100) await expect(name).toContainText(id);
      else await expect(name).not.toContainText(id);
      const search = swarm.getByRole("searchbox", { name: "Search this Cluster" });
      if (count > 6) {
        await search.fill("no results");
        await expect(swarm.getByText(`0 of ${count} shown`)).toBeVisible();
        await expect(rows).toHaveCount(0);
        await search.fill(id.toUpperCase());
        await expect(rows).toHaveCount(1);
      } else await expect(search).toHaveCount(0);
      const details = last.getByText("Key prefix");
      await expect(details).toBeHidden();
      await last.locator("summary").press("Enter");
      await expect(details).toBeVisible();
      await expect(last.getByRole("definition").filter({ hasText: id })).toBeVisible();
      if (count > 6) {
        await search.fill("no results");
        await expect(swarm.getByText("Key prefix")).toHaveCount(0);
        await search.clear();
        await expect(rows).toHaveCount(count);
        await expect(details).toBeHidden();
      }
      expect(reads).toBe(1);
      await expect(swarm).toContainText("Guard can’t tell who’s online");
      if (count === 1) {
        await expect(swarm).toContainText("Key paired");
        await expect(swarm).not.toContainText("capabilities verified");
        await expect(swarm).toContainText("Capabilities not checked");
        pending = true;
        await page.evaluate(() => window.dispatchEvent(new Event("focus")));
        await expect(swarm).toContainText("Verification pending");
        await expect(swarm).not.toContainText("capabilities verified");
        await expect(swarm.getByRole("button", { name: /send|run|launch|approve|request work/i })).toHaveCount(0);
      }
      removed = true;
      await page.evaluate(() => window.dispatchEvent(new Event("focus")));
      if (count === 1) await expect(swarm.getByText(/No agents yet/)).toBeVisible();
      else await expect(rows).toHaveCount(count - 1);
      await expect(swarm.getByRole("definition").filter({ hasText: id })).toHaveCount(0);
      await expect(swarm.getByText("Key prefix").filter({ visible: true })).toHaveCount(0);
    }
    expect(writes).toEqual([]);
  });
}

test("same names keep distinct sources", async ({ page }) => {
  await openEnabledNetworks(page);
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: 1, local_networks: [{ network_id: "team", display_name: "Team", mls_epoch: 2 }],
  } }));
  await page.route("**/v1/agent-network/agents", route => route.fulfill({ json: {
    items: ["muse", "grok", "grok"].map((provider, i) => ({
      network_id: "team", agent_id: "record-" + i, display_name: i === 2 ? "RIVER" : "River",
      provider, fingerprint_prefix: "key-" + i, state: "paired", capability_state: "verified",
    })),
  } }));
  await page.getByText("Browse Clusters", { exact: true }).click();
  await page.getByRole("button", { name: "Team", exact: true }).click();
  const swarm = page.getByRole("region", { name: "Cluster overview" });
  await expect(swarm.getByRole("list", { name: "Cluster agents" }).locator("summary bdi"))
    .toHaveText(["River · Muse", "River · Grok · record-1", "RIVER · Grok · record-2"]);
});

test("an in-place key change closes pairing details without a loading transition", async ({ page }) => {
  // A workspace refresh unmounts details. Keep the same component mounted here.
  const { build } = await import("vite");
  const bundle = await build({
    configFile: false, logLevel: "error", define: { "process.env.NODE_ENV": '"production"' },
    build: { write: false, lib: { entry: "e2e/network-swarm-fixture.tsx", formats: ["es"] } },
  });
  const output = Array.isArray(bundle) ? bundle[0] : bundle;
  if (!output || !("output" in output)) throw new Error("Missing roster fixture");
  await page.setContent('<div id="root"></div>');
  await page.addScriptTag({ type: "module", content: output.output[0].code });
  await page.getByRole("list", { name: "Cluster agents" }).locator("summary").click();
  await expect(page.getByText("pair-one")).toBeVisible();
  await page.getByRole("button", { name: "Rotate" }).click();
  await expect(page.getByText("pair-two")).toHaveCount(1);
  await expect(page.getByText("pair-two")).toBeHidden();
  await expect(page.getByText("pair-one")).toHaveCount(0);
});
