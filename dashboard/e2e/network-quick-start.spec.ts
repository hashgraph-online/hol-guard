import { expect, test, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { defaultSettingsPayload } from "./fixture-states";
import { openNetwork } from "./network-enrollment-fixtures";
import { settingsFixture } from "./network-settings-fixture";

const DAEMON = "guardDaemon=http://127.0.0.1:4175";
const device = "device:" + "a".repeat(64);
const starter = "/home/example/Guard Cluster";
const password = "fixture valid";
type Reply = { app: string; text: string };
const revision = (n: number) => String(n).repeat(64);

/** A Guard with its notes on, two apps it can start and no Cluster yet. */
async function firstRun(page: Page, options: { gated?: boolean; cluster?: boolean; draft?: string; unconfirmed?: boolean; lateDraft?: Promise<void>; apps?: string[] } = {}) {
  await openNetwork(page);
  const ready = JSON.parse(readFileSync(new URL("../src/context-assistance/fixtures/intent-state.json", import.meta.url), "utf8")).native_test.ready_observation;
  const preferences = { ...ready.preferences, features: { ...ready.preferences.features, agent_context: true, shared_agents: true },
    storage: { ...ready.preferences.storage, mode: "sqlite" }, limits: { ...ready.preferences.limits, max_active_workspaces: 2 } };
  const made = { clusters: options.cluster ? 1 : 0, creates: 0, apps: [] as string[], grants: [] as string[], questions: [] as Record<string, unknown>[],
    replies: [] as Reply[], ended: false, earlier: [] as { message: unknown; replies: Reply[] }[] };
  const thread = () => {
    const question = made.questions.at(-1);
    if (!question) return null;
    const participants = (question.participants as string[][]).map(([session]) => session.replace("start:", ""));
    const done = made.replies.length === participants.length;
    return { thread_id: "thread-" + made.questions.length, ...(made.earlier.length ? { earlier: made.earlier } : {}),
      ...(done || (made.ended && made.earlier.length) ? { follow_up_scopes: participants.map(app => "scope-" + app) } : {}), message: question.message, participants, folders: participants.map(() => starter),
      replies: made.replies, next: participants[made.replies.length] ?? null, requested: true, ...(made.ended ? { ended: true } : {}) };
  };
  const hold = { send: undefined as Promise<void> | undefined, read: undefined as Promise<void> | undefined, roster: undefined as Promise<void> | undefined, failSend: false, loseSend: false, loseCreate: false, statusDown: false };
  let saved = { revision: revision(0), message: options.draft ?? "", unconfirmed: options.unconfirmed ?? false };
  const result = (value: unknown) => ({ json: { schema: "guard-cigar-workspace-result.v1", data_role: true, result: value } });
  const scope = (app: string) => ({ workspace: starter, app, scope_id: "scope-" + app, sources: [], policy_revision: "f".repeat(64),
    sharing: { mode: "shared_broker", client_lease_seconds: 300, notes: { read: true, propose: true, documents: 0, revision: null } },
    network_context_admission: true, revoked: false, retained_contexts: 0 });
  await page.route("**/v1/settings", route => route.fulfill({ json: { ...defaultSettingsPayload, settings: {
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
  let late = options.lateDraft;
  await page.route("**/v1/context-assistance/workspace-access", async route => {
    const { update } = route.request().postDataJSON().input;
    if (late) {
      const first = result(saved), wait = late;
      late = undefined;
      await wait;
      return route.fulfill(first);
    }
    if (update) saved = { ...saved, revision: revision(1), message: update.message };
    return route.fulfill(result(saved));
  });
  await page.route("**/v1/context-assistance/workspace", async route => {
    const { action } = route.request().postDataJSON().input;
    if (action === "cluster_thread") {
      await hold.read;
      return route.fulfill(result({ thread: thread() }));
    }
    return route.fulfill(result({ agent_sessions: [], proposals: [], scopes: made.grants.map(scope) }));
  });
  await page.route("**/v1/context-assistance/workspace-grant", async route => {
    const { input, approval_password } = route.request().postDataJSON();
    if (options.gated && approval_password !== password) {
      return route.fulfill({ status: 403, json: { error: "approval_gate_denied", message: "Try your approval again." } });
    }
    if (input.action !== "start_cluster_thread") {
      expect(input).toMatchObject({ workspace: starter });
      made.grants.push(...input.apps);
      return route.fulfill(result({ scopes: input.apps.map(scope) }));
    }
    await hold.send;
    if (hold.failSend) return route.fulfill({ status: 409, json: { code: "context_resource_limit" } });
    const last = made.questions.at(-1);
    if (input.continues) expect(input.continues).toBe("thread-" + made.questions.length);
    made.earlier = input.continues ? made.ended ? made.earlier : [...made.earlier, { message: last?.message, replies: made.replies }] : [];
    made.replies = [];
    made.ended = false;
    made.questions.push(input);
    saved = { revision: revision(2), message: "", unconfirmed: false };
    if (hold.loseSend) return route.abort();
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
    startable_apps: options.apps ?? ["codex", "omp"],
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
  await page.goto(`/clusters${options.cluster ? "/home" : ""}?${DAEMON}`);
  return { made, hold, question: page.getByLabel("What do you need help with?"), start: page.getByRole("button", { name: "Start", exact: true }) };
}

test("one question and one approval take someone from nothing to a working Cluster", async ({ page }) => {
  const { made, hold, question, start } = await firstRun(page, { gated: true });
  await expect(page.getByRole("heading", { name: "Ask once. Your AI apps answer together." })).toBeVisible();
  await expect(question).toBeFocused();
  await start.click();
  await expect(question).toBeFocused();
  expect(made.clusters).toBe(0);

  await page.getByRole("button", { name: "Plan a week of easy dinners for two" }).click();
  await expect(question).toHaveValue("Plan a week of easy dinners for two");
  let send!: () => void;
  hold.send = new Promise(resolve => { send = resolve; });
  await start.click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Guard Cluster in your home folder");
  expect(made.clusters).toBe(0);

  // A mistyped password asks again and keeps what is already done.
  await dialog.locator('input[type="password"]').fill("wrong");
  await dialog.getByRole("button", { name: "Start", exact: true }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await dialog.locator('input[type="password"]').fill(password);
  await dialog.getByRole("button", { name: "Start", exact: true }).click();

  const steps = page.getByRole("list").filter({ hasText: "Make your private Cluster" });
  await expect(steps.locator('[aria-current="step"]')).toContainText("Send your question");
  // Coming back to the window re-reads Clusters. It must not replace the setup.
  const reread = page.waitForResponse("**/v1/agent-network/status");
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await reread;
  await expect(steps).toBeVisible();
  send();
  await expect(page).toHaveURL(/\/clusters\/home/);
  // The question stays in view and each answer appears under its app's name.
  const chat = page.getByRole("region", { name: "Group conversation" });
  await expect(chat.getByText("Plan a week of easy dinners for two", { exact: true })).toBeVisible();
  await expect(chat.getByRole("status").filter({ hasText: "Codex is working on a reply" })).toBeVisible();
  made.replies.push({ app: "codex", text: "Start with one tray bake. See [the recipe](https://example.com/tray)." });
  await expect(chat.getByRole("status").filter({ hasText: "Oh My Pi is working on a reply" })).toBeVisible({ timeout: 10_000 });
  await expect(chat.getByRole("link", { name: "https://example.com/tray" })).toBeVisible();
  made.replies.push({ app: "omp", text: "Here is a week that reuses leftovers:\n\n- **Monday:** tray-bake chicken\n- **Tuesday:** chicken wraps\n- **Wednesday:** lentil soup\n\nShop once on Sunday and freeze half the soup." });
  await expect(chat.getByRole("heading", { name: "Answer from Oh My Pi" })).toBeVisible({ timeout: 10_000 });
  await expect(chat.getByRole("listitem").first()).toHaveText("Monday: tray-bake chicken");
  expect(made).toMatchObject({ clusters: 1, apps: ["codex", "omp"], grants: ["codex", "omp"] });
  expect(made.questions).toEqual([expect.objectContaining({
    message: "Plan a week of easy dinners for two", draft_revision: revision(1), inboxes: null,
    participants: [["start:codex", "scope-codex"], ["start:omp", "scope-omp"]],
  })]);

  // A follow-up needs only the question. The same agents see what was said.
  const box = page.getByLabel("Message to agents");
  await expect(page.getByText("They can see this conversation.")).toBeVisible();
  await box.fill("Make it vegetarian");
  await page.getByRole("button", { name: "Send", exact: true }).click();
  await expect(dialog).toContainText("will see this conversation and your new question");
  await dialog.locator('input[type="password"]').fill(password);
  await dialog.getByRole("button", { name: "Send", exact: true }).click();
  await expect.poll(() => made.questions.length).toBe(2);
  await expect(dialog).toHaveCount(0);
  await expect(chat.getByText("Make it vegetarian", { exact: true })).toBeVisible();
  await expect(chat.getByText("Plan a week of easy dinners for two", { exact: true })).toBeVisible();
  expect(made.questions[1]).toMatchObject({ continues: "thread-1", message: "Make it vegetarian", attachment: null,
    participants: [["start:codex", "scope-codex"], ["start:omp", "scope-omp"]] });
  made.replies.push({ app: "codex", text: "Swap in beans." }, { app: "omp", text: "Bean tray bake on **Monday**." });
  await expect(chat.getByRole("heading", { name: "Answer from Oh My Pi" })).toHaveCount(2, { timeout: 10_000 });

  // A new topic leaves the conversation behind.
  await page.getByRole("button", { name: "Start something new" }).click();
  await expect(page.getByText("They won’t see this conversation.")).toBeVisible();
  await box.fill("Name my boat");
  await page.getByRole("button", { name: "Send", exact: true }).click();
  await dialog.locator('input[type="password"]').fill(password);
  await dialog.getByRole("button", { name: "Send", exact: true }).click();
  await expect.poll(() => made.questions.length).toBe(3);
  await expect(dialog).toHaveCount(0);
  await expect(chat.getByText("Name my boat", { exact: true })).toBeVisible();
  await expect(chat.getByText("Make it vegetarian", { exact: true })).toHaveCount(0);
  expect(made.questions[2]).not.toHaveProperty("continues");
});

test("a stopped setup explains itself and continues without a second Cluster", async ({ page }) => {
  const { made, hold, question, start } = await firstRun(page, { apps: ["codex"] });
  await expect(page.getByRole("heading", { name: "Ask a question. Get an answer right here." })).toBeVisible();
  await question.fill("Explain compound interest");
  hold.failSend = true;
  await start.click();
  await expect(page.getByRole("alert")).toContainText("Your agents are busy right now.");
  await expect(question).toHaveValue("Explain compound interest");
  await expect(page.getByRole("button", { name: "Open your Cluster" })).toBeVisible();
  hold.failSend = false;
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page).toHaveURL(/\/clusters\/home/);
  expect(made).toMatchObject({ clusters: 1, apps: ["codex"], grants: ["codex"] });
  expect(made.questions).toHaveLength(1);
});

test("an empty Cluster asks the same question and keeps an unfinished one", async ({ page }) => {
  const { made, question, start } = await firstRun(page, { cluster: true, draft: "Compare two phone plans" });
  await expect(question).toHaveValue("Compare two phone plans");
  await start.click();
  await expect(question).toHaveCount(0);
  await expect.poll(() => made.questions.length).toBe(1);
  expect(made.clusters).toBe(1);
  await expect(page.getByRole("heading", { name: "Getting your agents together" })).toHaveCount(0);
});

test("a saved question that arrives late does not replace the one being asked", async ({ page }) => {
  let arrive!: () => void, send!: () => void;
  const { hold, question, start } = await firstRun(page, { cluster: true, draft: "Plan a picnic", lateDraft: new Promise(resolve => { arrive = resolve; }) });
  hold.send = new Promise(resolve => { send = resolve; });
  hold.failSend = true;
  await question.fill("Plan a hike");
  await start.click();
  await expect(page.getByRole("alert")).toContainText("A different question was saved here in another window");
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.locator('[aria-current="step"]')).toContainText("Send your question");
  const read = page.waitForResponse("**/v1/context-assistance/workspace-access");
  arrive();
  await (await read).finished();
  send();
  await expect(page.getByRole("alert")).toContainText("Your agents are busy right now");
  await expect(question).toHaveValue("Plan a hike");
});

test("a question nobody finished can be asked again in one press", async ({ page }) => {
  const { made, question, start } = await firstRun(page, { cluster: true });
  await question.fill("Compare two phone plans");
  await start.click();
  await expect.poll(() => made.questions.length).toBe(1);
  made.ended = true;
  await expect(page.getByText("Conversation ended before Codex replied.")).toBeVisible({ timeout: 10_000 });
  const again = page.getByRole("form", { name: "Ask something new" });
  await again.getByRole("button", { name: "Use the same question" }).click();
  await expect(again.getByLabel("Message to agents")).toHaveValue("Compare two phone plans");
  await again.getByRole("button", { name: "Send", exact: true }).click();
  await expect.poll(() => made.questions.length).toBe(2);
  expect(made.questions[1]).toMatchObject({ message: "Compare two phone plans" });
  expect(made.questions[1]).not.toHaveProperty("continues");
});

test("asking an unfinished follow-up again keeps the conversation before it", async ({ page }) => {
  const { made, question, start } = await firstRun(page, { cluster: true });
  await question.fill("Plan three dinners");
  await start.click();
  await expect.poll(() => made.questions.length).toBe(1);
  made.replies.push({ app: "codex", text: "Soup." }, { app: "omp", text: "Soup, wraps and pasta." });
  const box = page.getByLabel("Message to agents");
  await expect(box).toBeVisible({ timeout: 10_000 });
  await box.fill("Make it shorter");
  await page.getByRole("button", { name: "Send", exact: true }).click();
  await expect.poll(() => made.questions.length).toBe(2);
  made.ended = true;
  await expect(page.getByText("They can see your earlier questions and answers.")).toBeVisible({ timeout: 10_000 });
  await page.getByRole("button", { name: "Use the same question" }).click();
  await page.getByRole("button", { name: "Send", exact: true }).click();
  await expect.poll(() => made.questions.length).toBe(3);
  expect(made.questions[2]).toMatchObject({ continues: "thread-2", message: "Make it shorter" });
  const chat = page.getByRole("region", { name: "Group conversation" });
  await expect(chat.getByText("Soup, wraps and pasta.")).toBeVisible();
  await expect(chat.getByText("Make it shorter", { exact: true })).toHaveCount(1);
});

test("coming back shows the conversation is opening, then a table that fits a phone", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  const { made, hold, question, start } = await firstRun(page, { cluster: true });
  await question.fill("Plan three dinners");
  await start.click();
  await expect.poll(() => made.questions.length).toBe(1);
  const table = "| Day | Dinner | Time | Ingredients |\n|---|---|---|---|\n| Monday | **Soup** | 20 minutes | Carrots, onions, lentils |";
  made.replies.push({ app: "codex", text: "Soup." }, { app: "omp", text: table });
  let open!: () => void;
  let list!: () => void;
  hold.read = new Promise(resolve => { open = resolve; });
  hold.roster = new Promise(resolve => { list = resolve; });
  await page.reload();
  await expect(page.getByText("Opening the conversation…")).toBeVisible();
  await expect(page.getByText("Ask your agents")).toHaveCount(0);
  const listed = page.waitForResponse("**/v1/agent-network/agents");
  list();
  await listed;
  await expect(page.getByText("Opening the conversation…")).toBeVisible();
  await expect(page.getByText("Ask your agents")).toHaveCount(0);
  open();
  const chat = page.getByRole("region", { name: "Group conversation" });
  await expect(chat.getByRole("columnheader", { name: "Dinner" })).toBeVisible();
  await expect(chat.getByRole("cell", { name: "Soup", exact: true })).toBeVisible();
  await expect(chat.getByText("|---|")).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
  await chat.getByRole("columnheader", { name: "Dinner" }).scrollIntoViewIfNeeded();
  await page.screenshot({ path: test.info().outputPath("table.png") });
});

test("a question that may already be on its way is not sent twice", async ({ page }) => {
  const { made, question, start } = await firstRun(page, { cluster: true, draft: "Compare two phone plans", unconfirmed: true });
  await expect(question).toHaveValue("Compare two phone plans");
  await start.click();
  await expect(page.getByRole("alert")).toContainText("Your question may already be on its way.");
  await page.getByRole("button", { name: "Open your Cluster" }).click();
  await expect(question).toHaveCount(0);
  expect(made.questions).toHaveLength(0);
});

test("a Cluster that turns up late is used instead of making a second one", async ({ page }) => {
  const { made, hold, question, start } = await firstRun(page);
  await question.fill("Explain compound interest");
  hold.loseCreate = true;
  await start.click();
  await expect(page.getByRole("alert")).toContainText("Guard couldn’t create your Cluster.");
  made.clusters = 1;
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page).toHaveURL(/\/clusters\/home/);
  await expect.poll(() => made.questions.length).toBe(1);
  expect(made.creates).toBe(1);
});

test("a lost reply after sending still opens the new conversation", async ({ page }) => {
  const { made, hold, question, start } = await firstRun(page, { cluster: true });
  // An older conversation must not be mistaken for this one.
  made.questions.push({ message: "Compare two phone plans", participants: [["start:codex", "scope-codex"]] });
  hold.loseSend = true;
  await question.fill("Compare two phone plans");
  await start.click();
  await expect(question).toHaveCount(0);
  await expect(page.getByRole("status").filter({ hasText: "Codex is working on a reply" })).toBeVisible();
  expect(made.questions).toHaveLength(2);
});

for (const cluster of [false, true]) test(`a failed refresh keeps a half-typed question ${cluster ? "in an empty Cluster" : "before the first Cluster"}`, async ({ page }) => {
  const { hold, question } = await firstRun(page, { cluster });
  await question.fill("Explain compound interest");
  hold.statusDown = true;
  const failed = page.waitForEvent("requestfailed", request => request.url().includes("/v1/agent-network/status"));
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await failed;
  await page.waitForTimeout(300);
  await expect(question).toHaveValue("Explain compound interest");
  hold.statusDown = false;
  const reread = page.waitForResponse("**/v1/agent-network/status");
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await reread;
  await page.waitForTimeout(300);
  await expect(question).toHaveValue("Explain compound interest");
});

test("an empty Cluster can still be set up by hand", async ({ page }) => {
  const { question } = await firstRun(page, { cluster: true });
  await page.getByRole("button", { name: "Choose agents yourself" }).click();
  await expect(question).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Group conversation" })).toBeVisible();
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

for (const width of [320, 375, 1280]) test("the first question fits a " + width + "px window", async ({ page }) => {
  await page.setViewportSize({ width, height: 812 });
  const { start } = await firstRun(page);
  await expect(start).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});
