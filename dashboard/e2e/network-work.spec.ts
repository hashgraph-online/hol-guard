import { expect, test } from "@playwright/test";
import { openNetwork } from "./network-enrollment-fixtures";

test("returning to Work clears a failed read after a successful reload", async ({ page }) => {
  const { openTab } = await openNetwork(page);
  let first = true;
  await page.route("**/v1/agent-network/work", (route) => {
    if (!first) return route.fulfill({ json: { items: [] } });
    first = false;
    return route.fulfill({ status: 500, json: { error: "read_failed" } });
  });
  await openTab("Work");
  const failure = page.getByText(/Guard could not load work/);
  await expect(failure).toBeVisible();
  await openTab("Activity");
  await openTab("Work");
  await expect(page.getByText("No delegated work has been requested.")).toBeVisible();
  await expect(failure).toHaveCount(0);
});

test("work deadlines enable expiry without refreshing or replacing local controls", async ({ page }) => {
  const start = Date.now();
  await page.clock.install({ time: start });
  const { openTab } = await openNetwork(page);
  await page.route("**/v1/agent-network/work**", route => route.fulfill({ json: {
    items: [1, 2].map(id => ({
      work_id: "job-" + id, state: "running", mode: "run", budget_units: 1,
      deadline_at: new Date(start + id * 60_000).toISOString(),
    })),
  } }));
  await openTab("Work");
  const pause = page.getByRole("button", { name: "Pause job-1" });
  const expire = page.getByRole("button", { name: /Mark expired job-/ });
  await expect(pause).toBeEnabled();
  await expect(expire).toHaveCount(0);
  await page.clock.fastForward(60_000);
  await expect(expire).toHaveCount(1);
  await expect(pause).toBeEnabled();
  await page.clock.fastForward(60_000);
  await expect(expire).toHaveCount(2);
});

test("work retries a failed first read after a stop without repeating the command", async ({ page }) => {
  const { openTab } = await openNetwork(page);
  let sent = 0;
  let failed = false;
  await page.route("**/v1/agent-network/work**", route => {
    if (route.request().method() === "POST") {
      sent++;
      return route.fulfill({ status: 202, json: { work_id: "job-1", state: "running" } });
    }
    if (sent && !failed) {
      failed = true;
      return route.abort();
    }
    return route.fulfill({ json: { items: [{
      work_id: "job-1", state: sent ? "stopped" : "running", mode: "run", budget_units: 1,
      deadline_at: "2099-01-01T00:00:00Z",
    }] } });
  });
  await openTab("Work");
  await page.getByRole("button", { name: "Stop job-1" }).click();
  await expect(page.getByText(/Guard could not load work/)).toBeVisible();
  await expect(page.getByText("Stop requested", { exact: true })).toBeVisible();
  await expect(page.getByText("Stopped", { exact: true })).toBeVisible({ timeout: 8000 });
  expect(sent).toBe(1);
});

test("a lost stop reply stays uncertain until a receipt arrives and never resends the command", async ({ page }) => {
  const start = Date.now();
  await page.clock.install({ time: start });
  const { openTab } = await openNetwork(page);
  let sent = 0;
  let confirmed = false;
  let readsAfterStop = 0;
  let releasePoll!: () => void;
  const slowPoll = new Promise<void>(resolve => { releasePoll = resolve; });
  await page.route("**/v1/agent-network/work**", async route => {
    const request = route.request();
    if (request.method() === "POST") {
      sent++;
      expect(request.url()).toMatch(/\/work\/job-1\/stop$/);
      expect(request.postDataJSON()).toEqual({});
      return route.abort();
    }
    if (sent && ++readsAfterStop === 2) return route.abort();
    if (readsAfterStop === 4) await slowPoll;
    return route.fulfill({ json: { items: [{
      work_id: "job-1", state: confirmed ? "stopped" : "running", mode: "run", budget_units: 1,
      deadline_at: new Date(start + 60000).toISOString(),
      pending_control: sent && !confirmed ? { action: "stop", requested_at: new Date(start).toISOString() } : null,
    }] } });
  });
  await openTab("Work");
  await page.getByRole("button", { name: "Stop job-1" }).click();
  await expect(page.getByText("Stop requested", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Stop job-1" })).toHaveCount(0);
  await page.clock.fastForward(3100);
  await expect(page.getByText(/Guard could not load work/)).toBeVisible();
  await expect(page.getByText("Stop requested", { exact: true })).toBeVisible();
  await page.clock.fastForward(3100);
  await expect(page.getByText(/Guard could not load work/)).toHaveCount(0);
  expect(readsAfterStop).toBeGreaterThanOrEqual(3);
  await page.clock.fastForward(22500);
  await expect.poll(() => readsAfterStop).toBe(4);
  await page.clock.fastForward(2000);
  await expect(page.getByText("Status unknown", { exact: true })).toBeVisible();
  releasePoll();
  await expect(page.getByRole("button", { name: "Refresh work" })).toBeEnabled();
  confirmed = true;
  await page.getByRole("button", { name: "Refresh work" }).click();
  await expect(page.getByText("Stopped", { exact: true })).toBeVisible();
  expect(sent).toBe(1);
});

test("work cancellation reloads after a conflict and blocks duplicate changes", async ({ page }) => {
  const { openTab } = await openNetwork(page);
  const requests: string[] = [];
  let releaseReload!: () => void;
  const holdReload = new Promise<void>((resolve) => { releaseReload = resolve; });
  let releaseRetry!: () => void;
  const holdRetry = new Promise<void>((resolve) => { releaseRetry = resolve; });
  let state = "awaiting_approval";
  await page.route("**/v1/agent-network/work**", async (route) => {
    const request = route.request();
    requests.push(request.method());
    if (request.method() === "GET") {
      if (state === "approved") await holdReload;
      return route.fulfill({ json: { items: [{
        work_id: "review #7", state, mode: "plan", budget_units: 12, deadline_at: "2099-01-01T00:00:00Z",
      }] } });
    }
    expect(new URL(request.url()).pathname).toBe("/v1/agent-network/work/review%20%237/cancel");
    if (state === "awaiting_approval") {
      state = "approved";
      return route.fulfill({ status: 409, json: { error: "work_state_conflict" } });
    }
    await holdRetry;
    state = "canceled";
    return route.fulfill({ json: { work_id: "review #7", state, result_digest: null } });
  });
  await openTab("Work");
  const cancel = page.getByRole("button", { name: "Cancel review #7" });
  await cancel.click();
  await expect(page.getByText(/Guard could not confirm the change/)).toBeVisible();
  await expect(cancel).toBeDisabled();
  releaseReload();
  await expect(page.getByText("Approved", { exact: true })).toBeVisible();
  await expect(page.getByText(/Guard could not confirm the change/)).toBeVisible();
  await cancel.click();
  await expect(cancel).toBeDisabled();
  await openTab("Activity");
  await openTab("Work");
  await expect(cancel).toBeDisabled();
  releaseRetry();
  await expect(page.getByText("Canceled", { exact: true })).toBeVisible();
  await expect(cancel).toHaveCount(0);
  await expect(page.getByText(/Guard could not confirm the change/)).toHaveCount(0);
  expect(requests).toEqual(["GET", "POST", "GET", "POST", "GET"]);
});
