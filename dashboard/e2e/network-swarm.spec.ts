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
    const agent = swarm.getByLabel("Inspect agent");
    if (!count) {
      await expect(swarm.getByRole("heading", { name: "No agents yet" })).toBeVisible();
      const empty = swarm.getByRole("status").filter({ hasText: "No agents yet" });
      await expect(empty).toContainText("Team.");
      expect(await empty.ariaSnapshot()).toContain("Team.");
      await expect(page.getByRole("button", { name: "Overview · Team", exact: true })).toBeFocused();
      await expect(agent).toHaveCount(0);
    } else {
      await expect(agent.locator("option")).toHaveCount(count);
      const id = "member-" + (count - 1);
      await agent.selectOption(id);
      for (const width of [1280, 375]) {
        await page.setViewportSize({ width, height: 812 });
        await expect.poll(() => swarm.evaluate(node => {
          const bounds = node.getBoundingClientRect();
          return bounds.right <= window.innerWidth && bounds.width >= 260 && node.scrollWidth <= node.clientWidth;
        })).toBe(true);
        if (count === 1) await swarm.screenshot({ path: test.info().outputPath(`connection-${width}.png`), animations: "disabled" });
      }
      const view = swarm.getByRole("combobox", { name: "View" });
      await view.selectOption("list");
      const selected = swarm.getByRole("button", { pressed: true });
      await expect(selected).toContainText(count === 8 ? "W".repeat(120) : "Planner");
      if (count === 1 || count === 8) await expect(selected).not.toContainText(id);
      else await expect(selected).toContainText(id);
      const search = swarm.getByRole("searchbox");
      await search.fill("no results");
      await expect(swarm.getByText(`0 of ${count} shown`)).toBeVisible();
      await search.fill(id.toUpperCase());
      await expect(swarm.getByRole("listitem")).toHaveCount(1);
      if (count === 100) await expect(selected).toContainText(id);
      await swarm.getByText(/Pairing details for/).click();
      await expect(swarm.getByText(id, { exact: true })).toBeVisible();
      await expect(swarm.getByText("Key prefix")).toBeVisible();
      await search.fill("no results");
      await expect(swarm.getByText(/Pairing details for/)).toHaveCount(0);
      await expect(swarm.getByText("Key prefix")).toHaveCount(0);
      await search.clear();
      await expect(agent).toHaveCount(0);
      await expect(selected).toBeVisible();
      await expect(swarm.getByText("Key prefix")).toBeHidden();
      // Type to select: arrow keys open the menu on macOS instead of changing the value.
      await view.press("m");
      await expect(view).toBeFocused();
      await expect(agent).toHaveValue(id);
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
      else await expect(agent.locator("option")).toHaveCount(count - 1);
      await expect(swarm).not.toContainText(id);
      await expect(swarm.getByText("Key prefix")).toBeHidden();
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
  const picker = swarm.getByLabel("Inspect agent");
  await expect(picker.locator("option")).toHaveText(["River · Muse", "River · Grok · record-1", "RIVER · Grok · record-2"]);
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
  await page.getByText(/Pairing details for/).click();
  await expect(page.getByText("pair-one")).toBeVisible();
  await page.getByRole("button", { name: "Rotate" }).click();
  await expect(page.getByText("pair-two")).toHaveCount(1);
  await expect(page.getByText("pair-two")).toBeHidden();
  await expect(page.getByText("pair-one")).toHaveCount(0);
});
