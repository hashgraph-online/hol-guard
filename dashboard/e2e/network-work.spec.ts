import { expect, test } from "@playwright/test";
import { openNetwork } from "./network-enrollment-fixtures";
import { defaultSettingsPayload } from "./fixture-states";

for (const mode of ["plan", "run"]) test("peer work uses a local draft without replay after a lost " + mode + " response", async ({ page }) => {
  const plan = mode === "plan";
  if (plan) await page.clock.install();
  const approve = plan ? "Approve plan once" : "Approve and run once";
  await page.setViewportSize({ width: 375, height: 740 });
  const { openTab } = await openNetwork(page);
  const pack = "a".repeat(64);
  const id = "b".repeat(64);
  const digest = "c".repeat(64);
  const workspace = "/projects/approved";
  let submissions = 0;
  let prepared = 0;
  let verified = false;
  const leaked: string[] = [];
  page.on("request", request => {
    if (request.url().includes("/v1/swarm/launch") ||
      (request.url().includes("/v1/agent-network/") && request.postData()?.includes("Private goal"))) leaked.push(request.url());
  });
  await page.route("**/v1/settings", route => route.fulfill({ json: { ...defaultSettingsPayload, settings: {
    ...defaultSettingsPayload.settings, network_alpha_eligible: true, experimental_agent_networks_enabled: true,
    approval_gate: { enabled: true, configured: true, fail_closed: false, cooldown_active: false },
  } } }));
  let failPoll = false;
  let failedPolls = 0;
  let pulseChecks = 0;
  await page.route("**/v1/approval-gate/pulse/poll", route => {
    pulseChecks++;
    return route.fulfill({ json: { status: "pending" } });
  });
  await page.route("**/v1/agent-network/work", route => {
    if (failPoll) {
      failedPolls++;
      return route.abort();
    }
    return route.fulfill({ json: { items: [{
      work_id: "peer-job", state: submissions && !plan ? "dispatching" : "awaiting_approval", mode, budget_units: 30,
      deadline_at: "2099-01-01T00:00:00Z", updated_at: new Date().toISOString(), capability_pack_digest: pack,
      origin: { network_id: "alpha", sender_key_id: "e".repeat(64), epoch: 2, package_id: "p1", scope_id: "admitted" },
    }, { work_id: "peer-" + "a".repeat(64), state: "running", mode: "run", budget_units: 60,
      deadline_at: "2099-01-01T00:00:00Z", origin: { network_id: "alpha", sender_key_id: "e".repeat(64) } }] } });
  });
  await page.route("**/v1/swarm", route => route.fulfill({ json: {
    schema: "guard-swarm-snapshot.v1", epoch: "local", observed_at_ms: 1, agents: [],
    discovery: { state: "ready", limited: false, detail: "" },
    adapters: ["codex", "claude-code"].map(id => ({ id, label: id, installed: true, launch_supported: true, detail: "" })),
  } }));
  await page.route("**/v1/context-assistance/workspace*", route => {
    const { input } = route.request().postDataJSON();
    const answer = (result: unknown) => route.fulfill({ json: { schema: "guard-cigar-workspace-result.v1", data_role: true, result } });
    if (input.action === "list") return answer({ scopes: [{
      app: "dashboard", scope_id: "live", workspace, network_context_admission: true, network_context_workspace_id: "admitted",
      network_execution_verified: verified,
      policy_revision: pack, revoked: false, retained_contexts: 0,
      sources: [{ source_id: "local", sha256: pack, path: "pack.md", documents: 1 }],
    }] });
    if (input.action === "prepare_network_work") {
      prepared++;
      expect(route.request().url()).toContain("/workspace-access");
      expect(input.launch.task).toContain("Private goal");
      expect(input.launch.harness).toBe(plan ? "claude-code" : "codex");
      expect(input.launch.task.startsWith("Return a written plan only.")).toBe(plan);
      expect(input.launch.workspace).toBe(workspace);
      return answer({ launch: input.launch, review_id: id, review_digest: digest, expires_in_seconds: 120 });
    }
    if (route.request().postDataJSON().approval_password === "unavailable") {
      return route.fulfill({ status: 503, json: { error: "native_approval_gate_unavailable", message: "The native approval authority did not answer. Retry the approval." } });
    }
    if (route.request().postDataJSON().approval_password === "refused") {
      return route.fulfill({ status: 403, json: { error: "approval_gate_required", message: "Enter the current proof." } });
    }
    submissions++;
    expect(input).toEqual({ action: "launch_network_work", scope_id: "live", review_id: id, review_digest: digest });
    if (plan) return route.fulfill({ status: 202, json: { error: "approval_gate_pulse_pending", pulse_request_id: "pending" } });
    return route.abort();
  });
  await openTab("Work");
  await expect(page.getByRole("status").filter({ hasText: "peer-job. Awaiting approval" })).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: "work item 2 ending in aaaaaa. Running" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Stop work item 2 ending in aaaaaa" })).toBeVisible();
  await page.getByRole("button", { name: "Set up " + mode }).click();
  const unavailable = page.getByRole("dialog", { name: "Local run setup" });
  await expect(unavailable.getByText(/hasn’t verified local execution/)).toBeVisible();
  await expect(page.getByLabel("Project directory")).toHaveCount(0);
  expect(prepared).toBe(0);
  await unavailable.getByRole("button", { name: "Close" }).click();
  verified = true;
  await page.getByRole("button", { name: "Set up " + mode }).click();
  await expect(page.getByLabel("Project directory")).toHaveAttribute("readonly", "");
  await expect(page.getByLabel("Goal", { exact: true })).toHaveValue("");
  await page.getByLabel("Goal", { exact: true }).fill("Private goal");
  if (plan) {
    failPoll = true;
    await page.clock.fastForward(3500);
    await expect.poll(() => failedPolls).toBeGreaterThan(0);
    await expect(page.getByText(/Guard could not load work/)).toBeAttached();
    await expect(page.getByLabel("Goal", { exact: true })).toHaveValue("Private goal");
    failPoll = false;
  }
  await page.getByRole("button", { name: plan ? "Review plan" : "Review local run" }).click();
  await expect(page.getByText(/Capability file · pack.md/)).toBeVisible();
  const dialog = page.getByRole("dialog", { name: plan ? "Approve one planning turn" : "Approve one local turn" });
  expect(await dialog.evaluate(node => node.scrollWidth <= node.clientWidth)).toBeTruthy();
  await dialog.getByLabel("Approval password").fill("refused");
  await dialog.getByRole("button", { name: approve }).click();
  await expect(dialog.getByText("Enter the current proof.")).toBeVisible();
  await dialog.getByLabel("Approval password").fill("unavailable");
  await dialog.getByRole("button", { name: approve }).click();
  await expect(dialog.getByText(/Retry the approval/)).toBeVisible();
  await expect(dialog.getByText(/Private goal/)).toBeVisible();
  expect(submissions).toBe(0);
  await page.locator('input[type="password"]:visible').fill("fixture approval");
  await page.getByRole("button", { name: approve }).click();
  if (plan) {
    await expect(page.getByText("Yanez Pulse", { exact: true }).first()).toBeVisible();
    await page.clock.fastForward(11000);
    await expect.poll(() => pulseChecks).toBeGreaterThan(0);
    await page.clock.fastForward(121000);
    await expect(dialog).toHaveCount(0);
  }
  await expect(page.getByText(/Guard could not confirm the launch/)).toBeVisible();
  await page.getByRole("button", { name: "Refresh work" }).click();
  if (!plan) await expect(page.getByText("Starting", { exact: true })).toBeVisible();
  expect({ prepared, submissions, leaked }).toEqual({ prepared: 1, submissions: 1, leaked: [] });
});

test("a lost dispatch cancellation keeps its pending receipt until refresh", async ({ page }) => {
  const { openTab } = await openNetwork(page);
  let cancel = false;
  await page.route("**/v1/agent-network/work**", route => {
    if (route.request().method() === "POST") cancel = true;
    if (cancel) return route.abort();
    return route.fulfill({ json: { items: [{
      work_id: "job", state: "dispatching", mode: "run", budget_units: 30,
      deadline_at: "2099-01-01T00:00:00Z", updated_at: new Date().toISOString(),
    }] } });
  });
  await openTab("Work");
  await page.getByRole("button", { name: "Cancel job" }).click();
  await expect(page.getByText(/Guard could not load work/)).toBeVisible();
  await expect(page.getByText("Cancellation requested", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Cancel job" })).toHaveCount(0);
});

test("a missing launch receipt only refreshes the original request", async ({ page }) => {
  const { openTab } = await openNetwork(page);
  const writes: string[] = [];
  let state = "dispatching";
  await page.route("**/v1/agent-network/work**", route => {
    if (route.request().method() !== "GET") writes.push(route.request().url());
    return route.fulfill({ json: { items: [{
      work_id: "job-1", state, mode: "run", budget_units: 30,
      deadline_at: "2099-01-01T00:00:00Z", updated_at: "2000-01-01T00:00:00Z",
    }] } });
  });
  await openTab("Work");
  await expect(page.getByText("Start unconfirmed", { exact: true })).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: "Start unconfirmed" })).toContainText("Refresh work to check the original request");
  await expect(page.getByRole("button", { name: "Cancel job-1" })).toBeEnabled();
  state = "failed";
  await page.getByRole("button", { name: /Refresh work/i }).click();
  await expect(page.getByText("Failed", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Cancel job-1" })).toHaveCount(0);
  expect(writes).toEqual([]);
});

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
  const status = page.getByRole("listitem").filter({ hasText: "job-1" }).getByRole("status");
  await expect(status).toContainText("job-1. Running");
  const original = await status.elementHandle();
  await page.getByRole("button", { name: "Stop job-1" }).click();
  await expect(status).toContainText("Stop requested");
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
  await expect(status).toHaveText(/Status unknown.*Refresh work to check again/);
  releasePoll();
  await expect(page.getByRole("button", { name: "Refresh work" })).toBeEnabled();
  confirmed = true;
  await page.getByRole("button", { name: "Refresh work" }).click();
  await expect(status).toContainText("job-1. Stopped");
  expect(await original.evaluate(node => node.isConnected && node.textContent?.includes("job-1. Stopped"))).toBe(true);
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
