import { expect, test } from "@playwright/test";
import { fixture } from "./cigar-workspace-fixture";
import { chooseMenuOption } from "./select-menu";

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
    await panel.getByRole("button", { name: "Connect", exact: true }).click();
    const proof = page.getByRole("dialog", { name: "Connect this app" });
    await expect(proof).toContainText(workspace);
    await expect(proof).toContainText(access);
    await expect(proof.getByText(/reviewed Network context/)).toHaveCount(shared ? 1 : 0);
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
