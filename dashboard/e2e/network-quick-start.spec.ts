import { expect, test, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { defaultSettingsPayload } from "./fixture-states";
import { openNetwork } from "./network-enrollment-fixtures";
import { settingsFixture } from "./network-settings-fixture";

const DAEMON = "guardDaemon=http://127.0.0.1:4175";
const device = "device:" + "a".repeat(64);
const starter = "/home/example/Guard Cluster";
const password = "fixture valid";
type Ask = { state: "on" | "off" | "another_cluster"; apps?: string[]; paused?: boolean };
type Reply = { app: string; text: string };
const revision = (n: number) => String(n).repeat(64);

/** A Guard with its notes on, two apps it can start and no Cluster yet. */
async function firstRun(page: Page, options: { gated?: boolean; cluster?: boolean; apps?: string[]; joined?: string[]; ask?: Ask; used?: string[]; busy?: number } = {}) {
  await openNetwork(page);
  const ready = JSON.parse(readFileSync(new URL("../src/context-assistance/fixtures/intent-state.json", import.meta.url), "utf8")).native_test.ready_observation;
  const preferences = { ...ready.preferences, features: { ...ready.preferences.features, agent_context: true, shared_agents: true },
    storage: { ...ready.preferences.storage, mode: "sqlite" }, limits: { ...ready.preferences.limits, max_active_workspaces: 2 } };
  const made = { clusters: options.cluster ? 1 : 0, creates: 0, apps: [...options.joined ?? []], grants: [...options.joined ?? []], settings: options.ask?.state === "on" ? [...options.joined ?? []] : [] as string[],
    ask: options.ask ?? { state: "off" } as Ask, allowed: [] as Record<string, unknown>[], fromApp: false, questions: [] as Record<string, unknown>[],
    replies: [] as Reply[], ended: false, earlier: [] as { message: unknown; replies: Reply[] }[] };
  const thread = () => {
    const question = made.questions.at(-1);
    if (!question) return null;
    const participants = (question.participants as string[][]).map(([session]) => session.replace("start:", ""));
    const done = made.replies.length === participants.length;
    return { thread_id: "thread-" + made.questions.length, ...(made.earlier.length ? { earlier: made.earlier } : {}),
      ...(done || (made.ended && made.earlier.length) ? { follow_up_scopes: participants.map(app => "scope-" + app) } : {}), message: question.message, participants, folders: participants.map(() => starter),
      replies: made.replies, ...(made.fromApp ? { from_app: true } : {}), next: participants[made.replies.length] ?? null, requested: true, ...(made.ended ? { ended: true } : {}) };
  };
  const hold = { allow: undefined as Promise<void> | undefined, read: undefined as Promise<void> | undefined, roster: undefined as Promise<void> | undefined, failAllow: false, loseCreate: false, loseSave: false, statusDown: false, projectsDown: false, unsafe: [] as string[] };
  let saved = { revision: revision(0), message: "", unconfirmed: false };
  const result = (value: unknown) => ({ json: { schema: "guard-cigar-workspace-result.v1", data_role: true, result: value } });
  const scope = (app: string) => ({ workspace: starter, app, scope_id: "scope-" + app, sources: [], policy_revision: "f".repeat(64),
    sharing: { mode: "shared_broker", client_lease_seconds: 300, notes: { read: true, propose: true, documents: 0, revision: null } },
    network_context_admission: true, revoked: false, retained_contexts: 0 });
  await page.route("**/v1/settings", route => options.gated && route.request().method() === "POST" && route.request().postDataJSON().approval_password !== password
    ? route.fulfill({ status: 403, json: { error: "approval_gate_denied" } }) : route.fulfill({ json: { ...defaultSettingsPayload, settings: {
    ...defaultSettingsPayload.settings, network_alpha_eligible: true, experimental_agent_networks_enabled: true,
    context_assistance: preferences, context_assistance_requested: preferences,
    ...(options.gated ? { approval_gate: { enabled: true, configured: true, cooldown_seconds: 0, totp_enabled: false } } : {}),
  } } }));
  const state = { ...ready, preferences, effective_preferences: preferences, capabilities: { shared_agents: true, private_persistence: true },
    runtime: { ...ready.runtime, shared_compile_verified: true, persistence_compile_verified: true }, installation_options: [] };
  await page.route(/\/v1\/context-assistance(?:\/installations)?$/, route => route.fulfill({ json: state }));
  await page.route("**/v1/context-assistance/jobs", route => route.fulfill({ json: {
    schema: "guard-cigar-versions-result.v1", result: { jobs: [] }, state,
  } }));
  await page.route("**/v1/context-assistance/folders", route => route.fulfill({ json: {
    schema: "guard-context-folders.v1", path: "/home/example", home: "/home/example", parent: "/home", name: "example", starter,
    separator: "/", project: false, places: [], roots: [], entries: [], truncated: false,
  } }));
  await page.route("**/v1/context-assistance/workspace-access", route => {
    const { action, update } = route.request().postDataJSON().input;
    if (action === "stop_cluster_ask") {
      made.ask = { state: "off" };
      return route.fulfill(result(made.ask));
    }
    if (update) saved = { ...saved, revision: revision(1), message: update.message };
    return route.fulfill(result(saved));
  });
  await page.route("**/v1/context-assistance/workspace", async route => {
    const { action } = route.request().postDataJSON().input;
    if (action === "cluster_thread") await hold.read;
    if (action === "cluster_thread") return route.fulfill(result({ thread: thread() }));
    if (action === "cluster_ask") return route.fulfill(result(made.ask));
    if (hold.projectsDown) return route.abort();
    return route.fulfill(result({ agent_sessions: [], proposals: [], scopes: [...made.grants.map(scope),
      ...Array.from({ length: options.busy ?? 0 }, (_, index) => ({ ...scope("codex"), workspace: "/home/example/project-" + index, scope_id: "scope-busy-" + index }))] }));
  });
  await page.route("**/v1/context-assistance/workspace-grant", async route => {
    const { input, approval_password } = route.request().postDataJSON();
    if (options.gated && approval_password !== password) {
      return route.fulfill({ status: 403, json: { error: "approval_gate_denied", message: "Try your approval again." } });
    }
    if (input.action === "allow_cluster_ask") {
      await hold.allow;
      if (hold.failAllow) return route.fulfill({ status: 409, json: { code: "context_stale" } });
      made.allowed.push(input);
      made.ask = { state: "on", apps: input.apps };
      return route.fulfill(result(made.ask));
    }
    if (input.action !== "start_cluster_thread") {
      expect(input).toMatchObject({ workspace: starter });
      made.grants.push(...input.apps);
      return route.fulfill(result({ scopes: input.apps.map(scope) }));
    }
    const last = made.questions.at(-1);
    if (input.continues) expect(input.continues).toBe("thread-" + made.questions.length);
    made.earlier = input.continues ? made.ended ? made.earlier : [...made.earlier, { message: last?.message, replies: made.replies }] : [];
    made.replies = [];
    made.ended = false;
    made.questions.push(input);
    saved = { revision: revision(2), message: "", unconfirmed: false };
    return route.fulfill(result({ thread: thread() }));
  });
  await page.route("**/v1/agent-network/networks", route => {
    made.creates++;
    if (hold.loseCreate) return route.abort();
    made.clusters++;
    return route.fulfill({ status: 201, json: { network_id: "home", display_name: "My Cluster" } });
  });
  await page.route("**/v1/agent-network/status", route => hold.statusDown ? route.abort() : route.fulfill({ json: {
    enabled: true, enrollment_auth: "cloud_dpop_v1", enrollment_available: false, networks: made.clusters,
    startable_apps: options.apps ?? ["codex", "omp"], ...(options.used ? { used_apps: options.used } : {}),
    local_networks: made.clusters ? [{ network_id: "home", display_name: "My Cluster", can_invite: true, mls_epoch: 1, device_enrollment_ref: device,
      local_app_setup: true, can_start_codex: true, can_start_omp: true }] : [],
  } }));
  const item = (app: string) => ({ network_id: "home", agent_id: "local-" + app, state: "local", provider: app, display_name: "This device", fingerprint_prefix: "" });
  await page.route("**/v1/agent-network/agents", async route => {
    if (route.request().method() !== "POST") await hold.roster;
    if (route.request().method() !== "POST") return route.fulfill({ json: { items: made.apps.map(item), recovery_required: false } });
    const app = route.request().postDataJSON().local_app;
    made.apps.push(app);
    return route.fulfill({ status: 201, json: item(app) });
  });
  let reviewing: string | undefined;
  await page.route("**/v1/agent-network/app-setup", route => {
    const { action, app, review_id, approval_password, network_id, device_ref } = route.request().postDataJSON();
    expect({ network_id, device_ref }).toEqual({ network_id: "home", device_ref: device });
    if (action === "check") return route.fulfill({ json: { state: made.settings.includes(app) ? "configured" : "not_added" } });
    if (action === "preview") {
      if (hold.unsafe.includes(app)) return route.fulfill({ json: { state: "check_settings" } });
      // Only one review can be open at a time.
      expect(reviewing).toBeUndefined();
      reviewing = app;
      return route.fulfill({ json: { state: "review", review_id: "review-" + app } });
    }
    expect(review_id).toBe("review-" + reviewing);
    if (options.gated && approval_password !== password) return route.fulfill({ status: 403, json: { state: "approval_failed" } });
    reviewing = undefined;
    made.settings.push(app);
    return hold.loseSave ? route.abort() : route.fulfill({ json: { state: "saved" } });
  });
  await page.goto(`/clusters${options.cluster ? "/home" : ""}?${DAEMON}`);
  return { made, hold, connect: page.getByRole("button", { name: "Connect my apps" }) };
}

const ready = { cluster: true, joined: ["codex", "omp"], ask: { state: "on", apps: ["codex", "omp"] } as Ask };
const asked = (message: string) => ({ message, participants: [["start:codex", "scope-codex"], ["start:omp", "scope-omp"]] });

test("one press and one approval let someone’s own apps ask each other", async ({ page }) => {
  const { made, hold, connect } = await firstRun(page, { gated: true });
  // Guard’s own question box must not flash up while the page finds out what was asked.
  await page.evaluate(() => new MutationObserver(() => {
    if (document.querySelector('[aria-label="Group conversation"]')) (window as { boxSeen?: boolean }).boxSeen = true;
  }).observe(document.body, { childList: true, subtree: true }));
  await expect(page.getByRole("heading", { name: "Your AI apps can work together now." })).toBeVisible();
  for (const app of ["Codex", "Oh My Pi"]) await expect(page.getByRole("checkbox", { name: app })).toBeChecked();
  let allow!: () => void;
  hold.allow = new Promise(resolve => { allow = resolve; });
  await connect.click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("backs up each settings file first");
  await expect(dialog).toContainText("Guard Cluster in your home folder");
  expect(made.clusters).toBe(0);

  // A mistyped password asks again before anything is made.
  await dialog.locator('input[type="password"]').fill("wrong");
  await dialog.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  expect(made).toMatchObject({ clusters: 0, apps: [], settings: [] });
  await dialog.locator('input[type="password"]').fill(password);
  await dialog.getByRole("button", { name: "Connect", exact: true }).click();

  const steps = page.getByRole("list").filter({ hasText: "Make your private Cluster" });
  await expect(steps.locator('[aria-current="step"]')).toContainText("Let them ask each other");
  // Coming back to the window re-reads Clusters. It must not replace the setup.
  const reread = page.waitForResponse("**/v1/agent-network/status");
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await reread;
  await expect(steps).toBeVisible();
  allow();
  await expect(page).toHaveURL(/\/clusters\/home/);
  expect(made).toMatchObject({ clusters: 1, apps: ["codex", "omp"], grants: ["codex", "omp"], settings: ["codex", "omp"] });
  expect(made.allowed).toEqual([{ action: "allow_cluster_ask", network_id: "home", device_ref: device, workspace: starter, apps: ["codex", "omp"] }]);

  // The next step is in their own app, so the page says what to type there.
  await expect(page.getByRole("heading", { name: "You’re connected. Now go ask something." })).toBeVisible({ timeout: 15_000 });
  await expect(page.getByText("Open a new conversation in Codex or Oh My Pi and say:")).toBeVisible();
  await expect(page.getByText("Ask my Cluster: should I lease or buy a car?")).toBeVisible();
  await expect(page.getByLabel("Message to agents")).toHaveCount(0);
  expect(await page.evaluate(() => (window as { boxSeen?: boolean }).boxSeen)).toBeFalsy();

  // A question asked in an app appears here without touching the page.
  made.fromApp = true;
  made.questions.push(asked("Should I lease or buy a car?"));
  const chat = page.getByRole("region", { name: "Group conversation" });
  await expect(chat.getByText("Should I lease or buy a car?", { exact: true })).toBeVisible({ timeout: 10_000 });
  await expect(chat.getByText("Asked from one of your apps")).toBeVisible();
  made.replies.push({ app: "codex", text: "Lease if you swap often." }, { app: "omp", text: "**Buy** if you keep it six years." });
  await expect(chat.getByRole("heading", { name: "Answer from Oh My Pi" })).toBeVisible({ timeout: 10_000 });
  await expect(page.getByRole("region", { name: "Ask from your apps" })).toContainText("say “Ask my Cluster”");
});

test("an app left out is not changed, and someone must be able to answer", async ({ page }) => {
  const { made, connect } = await firstRun(page);
  await page.getByRole("checkbox", { name: "Oh My Pi" }).uncheck();
  await page.getByRole("checkbox", { name: "Codex" }).uncheck();
  await expect(connect).toBeDisabled();
  await expect(page.getByText("Keep Codex or Oh My Pi so someone can answer.")).toBeVisible();
  await page.getByRole("checkbox", { name: "Codex" }).check();
  await connect.click();
  await expect(page).toHaveURL(/\/clusters\/home/);
  expect(made).toMatchObject({ apps: ["codex"], grants: ["codex"], settings: ["codex"] });
});

test("an app whose settings can’t be changed safely is named and the rest still work", async ({ page }) => {
  const { made, hold, connect } = await firstRun(page);
  hold.unsafe = ["omp"];
  await connect.click();
  await expect(page.getByRole("heading", { name: "Your Cluster is ready. Oh My Pi needs a hand." })).toBeVisible();
  expect(made).toMatchObject({ settings: ["codex"], ask: { state: "on", apps: ["codex", "omp"] } });
  await page.getByRole("button", { name: "Open your Cluster" }).click();
  await expect(page).toHaveURL(/\/clusters\/home/);
});

test("a lost reply is checked before an app is called unfinished", async ({ page }) => {
  const { made, hold, connect } = await firstRun(page);
  hold.loseSave = true;
  await connect.click();
  await expect(page).toHaveURL(/\/clusters\/home/);
  expect(made).toMatchObject({ settings: ["codex", "omp"], ask: { state: "on" } });
});

test("asking is not allowed when no app could be given Guard", async ({ page }) => {
  const { made, hold, connect } = await firstRun(page);
  hold.unsafe = ["codex", "omp"];
  await connect.click();
  await expect(page.getByRole("alert")).toContainText("none of them can ask yet");
  expect(made.allowed).toEqual([]);
  await page.getByRole("button", { name: "Open your Cluster" }).click();
  await expect(page).toHaveURL(/\/clusters\/home/);
});

test("an app Guard doesn’t protect yet is offered too, and can only ask", async ({ page }) => {
  const { made, connect } = await firstRun(page, { used: ["claude-code", "codex"] });
  await expect(page.getByText("3 apps found")).toBeVisible();
  await expect(page.getByRole("checkbox", { name: "Claude Code" })).toBeChecked();
  await connect.click();
  await expect(page.getByText("Open a new conversation in Claude Code, Codex, or Oh My Pi and say:")).toBeVisible({ timeout: 15_000 });
  await expect(page.getByText("Codex and Oh My Pi will answer")).toBeVisible();
  expect(made.allowed[0]).toMatchObject({ apps: ["codex", "omp"] });
});

test("an app with no room to answer is named", async ({ page }) => {
  const { made, connect } = await firstRun(page, { busy: 1 });
  await connect.click();
  await expect(page.getByRole("heading", { name: /^Your Cluster is ready\. .* won’t answer yet\.$/ })).toBeVisible();
  expect((made.allowed[0].apps as string[]).length).toBe(1);
});

test("only apps with Guard in their settings are named for asking", async ({ page }) => {
  const { made } = await firstRun(page, ready);
  await expect(page.getByText("Open a new conversation in Codex or Oh My Pi and say:")).toBeVisible();
  // Someone takes Guard out of one app, then comes back to this window.
  made.settings = ["codex"];
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByText("Open a new conversation in Codex and say:")).toBeVisible();
  made.settings = [];
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByRole("heading", { name: "None of your apps can ask yet" })).toBeVisible();
});

test("asking that is paused says so and can be turned back on", async ({ page }) => {
  const { made, connect } = await firstRun(page, { ...ready, ask: { ...ready.ask, paused: true } });
  await expect(page.getByRole("heading", { name: "Asking is paused" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Stop apps from asking" })).toBeVisible();
  await page.getByRole("button", { name: "Turn it back on" }).click();
  await connect.click();
  await expect(page.getByRole("heading", { name: "You’re connected. Now go ask something." })).toBeVisible({ timeout: 15_000 });
  expect(made.ask.paused).toBeUndefined();
});

test("a stopped setup explains itself and continues without a second Cluster", async ({ page }) => {
  const { made, hold, connect } = await firstRun(page, { apps: ["codex"] });
  hold.failAllow = true;
  await connect.click();
  await expect(page.getByRole("alert")).toContainText("What’s done is saved, so you can try again.");
  await expect(page.getByRole("button", { name: "Open your Cluster" })).toBeVisible();
  hold.failAllow = false;
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page).toHaveURL(/\/clusters\/home/);
  expect(made).toMatchObject({ clusters: 1, creates: 1, apps: ["codex"], grants: ["codex"], settings: ["codex"] });
});

test("a Cluster that turns up late is used instead of making a second one", async ({ page }) => {
  const { made, hold, connect } = await firstRun(page);
  hold.loseCreate = true;
  await connect.click();
  await expect(page.getByRole("alert")).toContainText("Guard couldn’t create your Cluster.");
  made.clusters = 1;
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page).toHaveURL(/\/clusters\/home/);
  expect(made.creates).toBe(1);
});

test("an empty Cluster connects the same way and can be set up by hand", async ({ page }) => {
  const { made, connect } = await firstRun(page, { cluster: true });
  await expect(connect).toBeVisible();
  await page.getByRole("button", { name: "Not now" }).click();
  await expect(page.getByRole("heading", { name: "Your AI apps can work together now." })).toHaveCount(0);
  expect(made.apps).toEqual([]);
  await expect(page.getByRole("button", { name: "Add an agent" })).toBeVisible();
});

test("a Cluster already in use offers asking, and it can be turned off again", async ({ page }) => {
  const { made, connect } = await firstRun(page, { ...ready, ask: { state: "off" } });
  await connect.click();
  await expect(page.getByRole("heading", { name: "Your AI apps can work together now." })).toBeVisible();
  await connect.click();
  await expect(page.getByRole("heading", { name: "You’re connected. Now go ask something." })).toBeVisible({ timeout: 15_000 });
  await page.getByRole("button", { name: "Stop apps from asking" }).click();
  await expect(page.getByRole("heading", { name: "Ask from the apps you already use" })).toBeVisible();
  expect(made.ask).toEqual({ state: "off" });
});

test("another Cluster that apps already ask is named before switching", async ({ page }) => {
  await firstRun(page, { ...ready, ask: { state: "another_cluster" } });
  await expect(page.getByRole("heading", { name: "Your apps ask another Cluster" })).toBeVisible();
  await page.getByRole("button", { name: "Use this Cluster" }).click();
  await expect(page.getByText("Your apps ask another Cluster now. This switches them to this one.")).toBeVisible();
});

test("trouble checking projects is named beside what to ask, and can be retried", async ({ page }) => {
  const { hold } = await firstRun(page, ready);
  hold.projectsDown = true;
  await page.reload();
  await expect(page.getByRole("heading", { name: "You’re connected. Now go ask something." })).toBeVisible();
  const trouble = page.getByText("Couldn’t check project access.");
  await expect(trouble).toBeVisible();
  hold.projectsDown = false;
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(trouble).toHaveCount(0);
});

test("Guard’s own question box is there for trying a Cluster out", async ({ page }) => {
  await firstRun(page, ready);
  await page.getByRole("button", { name: "Try it here first" }).click();
  await expect(page.getByRole("heading", { name: "Try it here" })).toBeVisible();
  await expect(page.getByLabel("Message to agents")).toBeVisible();
});

test("coming back shows the conversation is opening, then a table that fits a phone", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  const { made, hold } = await firstRun(page, ready);
  made.questions.push(asked("Plan three dinners"));
  const table = "| Day | Dinner | Time | Ingredients |\n|---|---|---|---|\n| Monday | **Soup** | 20 minutes | Carrots, onions, lentils |";
  made.replies.push({ app: "codex", text: "Soup." }, { app: "omp", text: table });
  let open!: () => void;
  let list!: () => void;
  hold.read = new Promise(resolve => { open = resolve; });
  hold.roster = new Promise(resolve => { list = resolve; });
  await page.reload();
  await expect(page.getByText("Opening the conversation…")).toBeVisible();
  await expect(page.getByLabel("Message to agents")).toHaveCount(0);
  const listed = page.waitForResponse("**/v1/agent-network/agents");
  list();
  await listed;
  await expect(page.getByText("Opening the conversation…")).toBeVisible();
  await expect(page.getByLabel("Message to agents")).toHaveCount(0);
  open();
  const chat = page.getByRole("region", { name: "Group conversation" });
  await expect(chat.getByRole("columnheader", { name: "Dinner" })).toBeVisible();
  await expect(chat.getByRole("cell", { name: "Soup", exact: true })).toBeVisible();
  await expect(chat.getByText("|---|")).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
});

test("a follow-up keeps the conversation and a new topic leaves it behind", async ({ page }) => {
  const { made } = await firstRun(page, { cluster: true, joined: ["codex", "omp"] });
  made.questions.push(asked("Plan a week of easy dinners for two"));
  made.replies.push({ app: "codex", text: "Start with one tray bake. See [the recipe](https://example.com/tray)." },
    { app: "omp", text: "- **Monday:** tray-bake chicken\n- **Tuesday:** chicken wraps" });
  await page.reload();
  const chat = page.getByRole("region", { name: "Group conversation" });
  await expect(chat.getByRole("listitem").first()).toHaveText("Monday: tray-bake chicken");
  const box = page.getByLabel("Message to agents");
  await expect(page.getByText("They can see this conversation.")).toBeVisible();
  await box.fill("Make it vegetarian");
  await page.getByRole("button", { name: "Send", exact: true }).click();
  await expect.poll(() => made.questions.length).toBe(2);
  await expect(chat.getByText("Make it vegetarian", { exact: true })).toBeVisible();
  await expect(chat.getByText("Plan a week of easy dinners for two", { exact: true })).toBeVisible();
  expect(made.questions[1]).toMatchObject({ continues: "thread-1", message: "Make it vegetarian", attachment: null,
    participants: [["start:codex", "scope-codex"], ["start:omp", "scope-omp"]] });
  made.replies.push({ app: "codex", text: "Swap in beans." }, { app: "omp", text: "Bean tray bake on **Monday**." });
  await expect(chat.getByRole("heading", { name: "Answer from Oh My Pi" })).toHaveCount(2, { timeout: 10_000 });

  await page.getByRole("button", { name: "Start something new" }).click();
  await expect(page.getByText("They won’t see this conversation.")).toBeVisible();
  await box.fill("Name my boat");
  await page.getByRole("button", { name: "Send", exact: true }).click();
  await expect.poll(() => made.questions.length).toBe(3);
  await expect(chat.getByText("Make it vegetarian", { exact: true })).toHaveCount(0);
  expect(made.questions[2]).not.toHaveProperty("continues");
});

test("a question nobody finished can be asked again in one press", async ({ page }) => {
  const { made } = await firstRun(page, { cluster: true, joined: ["codex", "omp"] });
  made.questions.push(asked("Compare two phone plans"));
  made.ended = true;
  await page.reload();
  await expect(page.getByText("Conversation ended before Codex replied.")).toBeVisible({ timeout: 10_000 });
  const again = page.getByRole("form", { name: "Ask something new" });
  await again.getByRole("button", { name: "Use the same question" }).click();
  await expect(again.getByLabel("Message to agents")).toHaveValue("Compare two phone plans");
  await again.getByRole("button", { name: "Send", exact: true }).click();
  await expect.poll(() => made.questions.length).toBe(2);
  expect(made.questions[1]).not.toHaveProperty("continues");
});

test("asking an unfinished follow-up again keeps the conversation before it", async ({ page }) => {
  const { made } = await firstRun(page, { cluster: true, joined: ["codex", "omp"] });
  made.questions.push(asked("Plan three dinners"), asked("Make it shorter"));
  made.earlier = [{ message: "Plan three dinners", replies: [{ app: "codex", text: "Soup." }, { app: "omp", text: "Soup, wraps and pasta." }] }];
  made.ended = true;
  await page.reload();
  await expect(page.getByText("They can see your earlier questions and answers.")).toBeVisible({ timeout: 10_000 });
  await page.getByRole("button", { name: "Use the same question" }).click();
  await page.getByRole("button", { name: "Send", exact: true }).click();
  await expect.poll(() => made.questions.length).toBe(3);
  expect(made.questions[2]).toMatchObject({ continues: "thread-2", message: "Make it shorter" });
  const chat = page.getByRole("region", { name: "Group conversation" });
  await expect(chat.getByText("Soup, wraps and pasta.")).toBeVisible();
  await expect(chat.getByText("Make it shorter", { exact: true })).toHaveCount(1);
});

for (const cluster of [false, true]) test(`a failed refresh keeps the choices ${cluster ? "in an empty Cluster" : "before the first Cluster"}`, async ({ page }) => {
  const { hold } = await firstRun(page, { cluster });
  // The page steps aside while Guard can’t be read, and comes back as it was.
  const omp = page.getByRole("checkbox", { name: "Oh My Pi", includeHidden: true });
  await omp.uncheck();
  hold.statusDown = true;
  const failed = page.waitForEvent("requestfailed", request => request.url().includes("/v1/agent-network/status"));
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await failed;
  await page.waitForTimeout(300);
  await expect(omp).not.toBeChecked();
  hold.statusDown = false;
  const reread = page.waitForResponse("**/v1/agent-network/status");
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await reread;
  await page.waitForTimeout(300);
  await expect(omp).not.toBeChecked();
});

test("saved devices and agents stay reachable before the first Cluster", async ({ page }) => {
  await firstRun(page);
  await page.getByRole("button", { name: "Devices and agents" }).click();
  await expect(page.getByRole("navigation", { name: "Cluster sections" }).getByRole("button", { name: "Agents" })).toHaveAttribute("aria-current", "page");
});

test("without an app to start, the page says what to install and still offers a Cluster", async ({ page }) => {
  await firstRun(page, { apps: [] });
  await expect(page.getByRole("heading", { name: "Work together in Clusters" })).toBeVisible();
  await expect(page.getByText("Install Codex or Oh My Pi")).toBeVisible();
  await expect(page.getByRole("button", { name: "Join a Cluster" })).toBeVisible();
});

test("Clusters turns on where you are", async ({ page }) => {
  const { writes } = await settingsFixture(page, true);
  await page.goto(`/clusters?${DAEMON}`);
  await page.getByRole("button", { name: "Turn on Clusters" }).click();
  await expect(page.getByRole("button", { name: "Join a Cluster" })).toBeVisible();
  await expect(page).toHaveURL(/\/clusters\?/);
  expect(writes).toEqual([true]);
});

test("turning Clusters on sends the approval and changes nothing else", async ({ page }) => {
  await settingsFixture(page, true);
  let body: unknown;
  await page.route("**/v1/settings", route => {
    if (route.request().method() === "POST") body = route.request().postDataJSON();
    return route.fulfill({ json: { ...defaultSettingsPayload, settings: { ...defaultSettingsPayload.settings,
      network_alpha_eligible: true, experimental_agent_networks_enabled: body !== undefined,
      approval_gate: { enabled: true, configured: true, cooldown_seconds: 0, totp_enabled: false } } } });
  });
  await page.goto(`/clusters?${DAEMON}`);
  await page.getByRole("button", { name: "Turn on Clusters" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.locator('input[type="password"]').fill(password);
  await dialog.locator('input[type="password"]').press("Enter");
  await expect.poll(() => body).toEqual({ settings: { experimental_agent_networks_enabled: true }, approval_password: password });
});

for (const width of [320, 375, 1280]) test("connecting apps fits a " + width + "px window", async ({ page }) => {
  await page.setViewportSize({ width, height: 812 });
  const { connect } = await firstRun(page);
  await expect(connect).toBeVisible();
  const fits = () => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth);
  expect(await fits()).toBe(true);
  if (process.env.CLUSTER_SHOTS) await page.screenshot({ path: `${process.env.CLUSTER_SHOTS}/connect-${width}.png`, fullPage: true });
  await connect.click();
  await expect(page.getByRole("heading", { name: "You’re connected. Now go ask something." })).toBeVisible({ timeout: 15_000 });
  expect(await fits()).toBe(true);
  if (process.env.CLUSTER_SHOTS) await page.screenshot({ path: `${process.env.CLUSTER_SHOTS}/ask-${width}.png`, fullPage: true });
});
