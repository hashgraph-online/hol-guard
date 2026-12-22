import { expect, test } from "@playwright/test";
import { openNetwork } from "./network-enrollment-fixtures";

test("two windows racing setup reuse one profile, even after tools restart", async ({ page, context }) => {
  const other = await context.newPage();
  const windows = [page, other];
  const sessions = await Promise.all(windows.map(tab => openNetwork(tab, "manual", "claude-code")));
  const scope = "a".repeat(64);
  const account = { account_suffix: "11223344", workspace_suffix: "55667788" };
  const writes: string[] = [];
  let running = false;
  let release!: () => void;
  const both = new Promise<void>(resolve => { release = resolve; });
  const panels = await Promise.all(windows.map(async (tab, index) => {
    await tab.route("**/v1/swarm", route => running ? route.fallback() : route.abort());
    await tab.route("**/broker/pair", async route => {
      const input = route.request().postDataJSON();
      if (input.action !== "list") {
        expect(input).toEqual({ action: "setup", name: index ? "Studio" : "River", profile_version: 1, scope });
        writes.push(input.name);
        if (writes.length === 2) release();
        await both;
      }
      const profiles = writes.length ? [{
        id: "c0818314-058f-42bc-a327-dc2341debffe", name: writes[0], isDefault: true, thisDevice: true,
      }] : [];
      await route.fulfill({ json: { account, scope, profiles } });
    });
    await tab.reload();
    await sessions[index].openTab("Agents");
    const panel = tab.getByRole("region", { name: "Device profiles" });
    await panel.getByRole("button", { name: "Set up or manage profiles" }).click();
    await panel.getByLabel("Work name").fill(index ? "Studio" : "River");
    return panel;
  }));
  await Promise.all(panels.map(panel => panel.getByRole("button", { name: "Set up this device" }).click()));
  for (const panel of panels) await expect(panel.getByText("Default", { exact: true })).toBeVisible();
  const reused = panels[writes[0] === "River" ? 1 : 0];
  await expect(reused.getByRole("status")).toContainText("kept your existing work name");
  running = true;
  for (const [i, tab] of windows.entries()) {
    sessions[i].restart();
    await tab.reload();
    await sessions[i].openTab("Agents");
    await panels[i].getByRole("button", { name: "Set up or manage profiles" }).click();
    await expect(panels[i].getByText(writes[0], { exact: true })).toBeVisible();
    await expect(panels[i].getByLabel("Work name")).toHaveCount(0);
    const registration = tab.getByRole("region", { name: "Add an agent to a Cluster" });
    const tool = registration.getByLabel("Managed agent");
    await expect(tool).toHaveValue("");
    await tool.selectOption({ label: i ? "Local · Claude Code" : "Local · Codex" });
    await registration.getByRole("button", { name: "Use my work name" }).click();
    await expect(registration.getByLabel("Agent name", { exact: true })).toHaveValue(writes[0]);
    // End managed runs while an unrelated observed process is still running.
    sessions[i].stopTools();
    await registration.getByRole("button", { name: "Refresh agents" }).click();
    await expect(registration.getByRole("button", { name: "Start a local task" })).toBeVisible();
    await expect(tool).toHaveCount(0);
    await expect(registration.getByRole("button", { name: "Get registration quote" })).toHaveCount(0);
    await expect(panels[i].getByText(writes[0], { exact: true })).toBeVisible();
    expect(sessions[i].calls).toEqual([]);
  }
  expect(writes.sort()).toEqual(["River", "Studio"]);
});

test("a profile on a different device cannot confirm setup here", async ({ page }) => {
  const { openTab } = await openNetwork(page, "manual");
  await page.route("**/broker/pair", route => route.fulfill({ json: {
    scope: "a".repeat(64), account: { account_suffix: "11223344", workspace_suffix: "55667788" },
    profiles: route.request().postDataJSON().action === "list" ? [] : [{
      id: "c0818314-058f-42bc-a327-dc2341debffe", name: "River", isDefault: true, thisDevice: false,
    }],
  } }));
  await openTab("Agents");
  const panel = page.getByRole("region", { name: "Device profiles" });
  await panel.getByRole("button", { name: "Set up or manage profiles" }).click();
  await panel.getByLabel("Work name").fill("River");
  await panel.getByRole("button", { name: "Set up this device" }).click();
  await expect(panel.getByRole("alert")).toContainText("confirm your profiles");
  await expect(panel.getByRole("status")).toHaveCount(0);
});
