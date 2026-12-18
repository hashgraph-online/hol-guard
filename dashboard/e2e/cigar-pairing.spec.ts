import { expect, test } from "@playwright/test";
import { fixture } from "./cigar-workspace-fixture";
import { chooseMenuOption } from "./select-menu";

test("pairing a second connection uses the full project listing after a new grant", async ({ page, baseURL }) => {
  const calls = await fixture(page, true, true, true, false, true);
  const workspace = "/Projects/team";
  const path = "notes/" + "release-".repeat(9) + "review.md";
  const project = { workspace, policy_revision: "a".repeat(64), retained_contexts: 0, revoked: false,
    sources: [{ source_id: "review", path, sha256: "b".repeat(64), documents: 1 }],
    sharing: { mode: "shared_broker", client_lease_seconds: 300, notes: { read: false, propose: false, documents: 0, revision: null } } };
  const grant = { ...project, app: "cursor", scope_id: "scope:cursor" };
  const scopes = [{ ...project, app: "dashboard", scope_id: "scope:dashboard", network_context_admission: false }];
  const respond = (result: unknown) => ({ json: { schema: "guard-cigar-workspace-result.v1", data_role: true, result } });
  await page.route("**/v1/context-assistance/workspace", async (route) => {
    const agent_sessions = ["first", "second", "stale"].map((session_id) => ({ session_id, phase: "pending", scope_id: null, expires_in_seconds: 200 }));
    await route.fulfill(respond(route.request().postDataJSON().input.action === "list_agents" ? { agent_sessions } : { scopes }));
  });
  await page.route("**/v1/context-assistance/workspace-grant", async (route) => {
    if (route.request().postDataJSON().input.action !== "grant") return route.fallback();
    scopes.push({ ...grant, network_context_admission: true });
    await route.fulfill(respond(grant));
  });
  await page.setViewportSize({ width: 375, height: 800 });
  await page.goto(`/cigar?guardDaemon=${baseURL}&section=access`);
  await page.getByText("How to get a connection code", { exact: true }).click();
  await expect(page.getByText("hol-guard", { exact: true })).toBeVisible();
  await expect(page.getByText("mcp serve --stdio", { exact: true })).toBeVisible();
  await expect(page.getByText("hol-guard mcp serve --stdio", { exact: true })).toBeVisible();
  for (const code of ["first", "second", "stale"]) {
    const panel = page.getByRole("region", { name: "App connection " + code });
    await chooseMenuOption(panel.getByRole("combobox", { name: "Which project?" }), workspace);
    await chooseMenuOption(panel.getByRole("combobox", { name: "Which app is this?" }), "cursor");
    if (code === "second") await expect(panel).toContainText("reviewed Cluster context");
    await panel.getByText("1 project file", { exact: true }).click();
    await expect(panel.getByText(path, { exact: true })).toBeVisible();
    expect(await panel.evaluate((node) => node.scrollWidth <= node.clientWidth)).toBe(true);
    await panel.getByRole("button", { name: "Connect", exact: true }).click();
    const proof = page.getByRole("dialog", { name: "Connect this app" });
    await expect(proof).toContainText("1 project file");
    if (code === "stale") project.sources[0].path = "other.md";
    await proof.getByLabel("Approval password").fill("pair-test-proof");
    await proof.getByRole("button", { name: "Connect", exact: true }).click();
    if (code === "stale") await expect(proof).toContainText("Project access changed");
    else await expect(proof).toHaveCount(0);
  }
  expect(scopes).toHaveLength(2);
  expect(calls.filter((call) => call.body?.input?.action === "authorize_agent").map((call) => call.body.input.scope_id))
    .toEqual([grant.scope_id, grant.scope_id]);
});

for (const limit of [1, 2]) {
  test("pairing explains capacity and preserves the selected project at limit " + limit, async ({ page, baseURL }) => {
    const calls = await fixture(page, true, true, true, false, true, limit);
    const workspace = "/Projects/team";
    const project = { workspace, policy_revision: "a".repeat(64), retained_contexts: 0, revoked: false, sources: [],
      sharing: { mode: "shared_broker", client_lease_seconds: 300, notes: { read: false, propose: false, documents: 0, revision: null } } };
    const scopes = [{ ...project, app: "dashboard", scope_id: "scope:dashboard" },
      { ...project, app: "cursor", scope_id: "scope:cursor" }].slice(0, limit);
    const removed: string[] = [];
    const approvals: string[] = [];
    let failNextList = false;
    const respond = (result: unknown) => ({ json: { schema: "guard-cigar-workspace-result.v1", data_role: true, result } });
    await page.route("**/v1/context-assistance/workspace", async route => {
      const agent_sessions = [{ session_id: "new", phase: "pending", scope_id: null, expires_in_seconds: 200 }];
      if (failNextList && route.request().postDataJSON().input.action === "list") {
        failNextList = false;
        return route.fulfill({ status: 503, json: {} });
      }
      await route.fulfill(respond(route.request().postDataJSON().input.action === "list_agents" ? { agent_sessions } : { scopes }));
    });
    await page.route("**/v1/context-assistance/workspace-grant", async route => {
      const { input } = route.request().postDataJSON();
      approvals.push(input.action);
      if (input.action !== "grant") return route.fallback();
      expect(input).toMatchObject({ workspace, app: "cline", sources: [] });
      const grant = { ...project, app: "cline", scope_id: "scope:cline" };
      scopes.push(grant);
      await route.fulfill(respond(grant));
    });
    await page.route("**/v1/context-assistance/workspace-access", async route => {
      const { input } = route.request().postDataJSON();
      expect(input).toEqual({ action: "revoke", scope_id: "scope:cursor", keep_scope_id: "scope:dashboard" });
      removed.push(input.scope_id);
      scopes.pop();
      failNextList = true;
      await route.fulfill(respond({ revoked: true, scope_id: input.scope_id }));
    });
    await page.setViewportSize({ width: 375, height: 800 });
    await page.goto(`/cigar?guardDaemon=${baseURL}&section=access`);
    const panel = page.getByRole("region", { name: "App connection new" });
    await chooseMenuOption(panel.getByRole("combobox", { name: "Which project?" }), workspace);
    const app = panel.getByRole("combobox", { name: "Which app is this?" });
    await chooseMenuOption(app, "cline");
    const warning = panel.getByText(/A new app needs its own slot/);
    await expect(warning).toBeVisible();
    if (limit === 1) {
      await expect(panel).toContainText("Custom limits");
      await expect(panel.getByText("Review removal")).toHaveCount(0);
      return;
    }
    await chooseMenuOption(app, "cursor");
    await expect(warning).toHaveCount(0);
    await chooseMenuOption(app, "cline");
    const review = panel.getByText("Review removal of Cursor");
    await review.click();
    const remove = panel.getByRole("button", { name: "Remove this entry" });
    await expect(remove).toBeVisible();
    expect(await panel.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
    await review.click();
    expect(removed).toEqual([]);
    await review.click();
    await remove.click();
    await expect(page.getByText(/Guard couldn’t verify which projects/)).toBeVisible();
    await expect(panel.getByText(/Review removal/)).toHaveCount(0);
    await page.getByRole("button", { name: "Refresh list" }).click();
    await expect(warning).toHaveCount(0);
    expect(removed).toEqual(["scope:cursor"]);
    await panel.getByRole("button", { name: "Connect", exact: true }).click();
    const proof = page.getByRole("dialog", { name: "Connect this app" });
    await expect(proof).toContainText(workspace);
    expect(approvals).toEqual([]);
    await proof.getByLabel("Approval password").fill("pair-test-proof");
    await proof.getByRole("button", { name: "Connect", exact: true }).click();
    await expect(proof).toHaveCount(0);
    expect(approvals).toEqual(["grant", "authorize_agent"]);
    expect(calls.find(call => call.body?.input?.action === "authorize_agent")?.body.input)
      .toEqual({ action: "authorize_agent", scope_id: "scope:cline", session_id: "new" });
  });
}

for (const shared of [true, false]) {
  test("pairing reviews saved app access and binds approval to the grant, sharing " + shared, async ({ page, baseURL }) => {
    const calls = await fixture(page, true, true, true, false, true);
    const workspace = "/Projects/my-app";
    const scope = { scope_id: "scope:saved", workspace, app: "cursor", policy_revision: "a".repeat(64), retained_contexts: 0,
      revoked: false, sources: [], network_context_admission: shared, sharing: { mode: "shared_broker", client_lease_seconds: 300,
        notes: { read: shared, propose: shared, documents: 0, revision: null } } };
    await page.route("**/v1/context-assistance/workspace", async (route) => {
      const result = route.request().postDataJSON().input.action === "list_agents"
        ? { agent_sessions: [{ session_id: "pair-01", phase: "pending", scope_id: null, expires_in_seconds: 200 }] }
        : { scopes: [scope] };
      await route.fulfill({ json: { schema: "guard-cigar-workspace-result.v1", data_role: true, result } });
    });
    await page.goto(`/cigar?guardDaemon=${baseURL}&section=access`);
    const panel = page.getByRole("region", { name: "App connection pair-01" });
    await chooseMenuOption(panel.getByRole("combobox", { name: "Which project?" }), workspace);
    const app = panel.getByRole("combobox", { name: "Which app is this?" });
    await chooseMenuOption(app, "cline");
    await panel.getByRole("checkbox", { name: /read shared notes/ }).check();
    await chooseMenuOption(app, "cursor");
    await expect(panel.getByRole("checkbox")).toHaveCount(0);
    const access = shared ? "It can read approved notes and suggest new ones for review." : "Shared notes are off.";
    await expect(panel).toContainText(access);
    await expect(panel).toContainText("No project files");
    await panel.getByRole("button", { name: "Connect", exact: true }).click();
    const proof = page.getByRole("dialog", { name: "Connect this app" });
    await expect(proof).toContainText(workspace);
    await expect(proof).toContainText(access);
    await expect(proof.getByText(/reviewed Cluster context/)).toHaveCount(shared ? 1 : 0);
    if (shared) scope.scope_id = "scope:replacement";
    await proof.getByLabel("Approval password").fill("pair-test-proof");
    await proof.getByRole("button", { name: "Connect", exact: true }).click();
    const grants = () => calls.filter((call) => call.path.endsWith("/workspace-grant")).map((call) => call.body.input);
    if (shared) {
      await expect(proof).toContainText("Project access changed");
      expect(grants()).toEqual([]);
    } else {
      await expect.poll(grants).toEqual([{ action: "authorize_agent", scope_id: "scope:saved", session_id: "pair-01" }]);
      await expect(proof).toHaveCount(0);
    }
  });
}
