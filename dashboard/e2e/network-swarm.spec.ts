import { expect, test } from "@playwright/test";
import { openEnabledNetworks } from "./network-settings-fixture";

for (const count of [0, 1, 8, 100]) {
  test(`Network Swarm inspects ${count} agents without sending or loading individual records`, async ({ page }) => {
    await openEnabledNetworks(page);
    await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
      enabled: true, networks: 1, local_networks: [{ network_id: "team", display_name: "Team", mls_epoch: 2 }],
    } }));
    let reads = 0;
    let removed = false;
    let pending = false;
    await page.route("**/v1/agent-network/agents", route => {
      reads++;
      return route.fulfill({ json: {
        items: Array.from({ length: count }, (_, i) => ({
          network_id: "team", agent_id: "member-" + i,
          display_name: i === 7 ? "W".repeat(120) : "Planner",
          provider: "api", fingerprint_prefix: "key-" + i,
          state: removed && i === count - 1 ? "revoked" : i % 2 ? "paused" : "paired",
          capability_state: pending ? "pending" : "verified",
        })),
      } });
    });
    const writes: string[] = [];
    page.on("request", req => {
      if (req.method() !== "GET" && /\/v1\/(swarm|agent-network)/.test(req.url())) writes.push(req.url());
    });
    await page.getByText("Browse Networks", { exact: true }).click();
    await page.getByRole("button", { name: "Team", exact: true }).click();
    const swarm = page.getByRole("region", { name: "Network Swarm" });
    const agent = swarm.getByLabel("Inspect agent");
    if (!count) {
      await expect(swarm.getByText(/No agents paired/)).toBeVisible();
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
      await expect(swarm.getByRole("button", { pressed: true })).toContainText(id);
      const search = swarm.getByRole("searchbox");
      await search.fill("no results");
      await expect(swarm.getByText(`0 of ${count} shown`)).toBeVisible();
      await search.fill(id.toUpperCase());
      await expect(swarm.getByRole("listitem")).toHaveCount(1);
      await swarm.getByText(/Pairing details for/).click();
      await expect(swarm.getByText("Key prefix")).toBeVisible();
      await view.press("ArrowUp");
      await expect(view).toBeFocused();
      await expect(agent).toHaveValue(id);
      expect(reads).toBe(1);
      await expect(swarm).toContainText("Online status is unknown");
      if (count === 1) {
        await expect(swarm).toContainText("Paired · capabilities verified");
        pending = true;
        await page.evaluate(() => window.dispatchEvent(new Event("focus")));
        await expect(swarm).toContainText("Verification pending");
        await expect(swarm).not.toContainText("capabilities verified");
        await expect(swarm.getByRole("button", { name: /send|run|launch|approve|request work/i })).toHaveCount(0);
      }
      removed = true;
      await page.evaluate(() => window.dispatchEvent(new Event("focus")));
      if (count === 1) await expect(swarm.getByText(/No agents paired/)).toBeVisible();
      else await expect(agent.locator("option")).toHaveCount(count - 1);
      await expect(swarm).not.toContainText(id);
      await expect(swarm.getByText("Key prefix")).toBeHidden();
    }
    expect(writes).toEqual([]);
  });
}
