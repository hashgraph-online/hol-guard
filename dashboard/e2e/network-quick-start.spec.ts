import { expect, test } from "@playwright/test";
import { defaultSettingsPayload } from "./fixture-states";
import { asked, type Ask, DAEMON, device, firstRun, password, ready, starter } from "./network-first-run-fixture";
import { settingsFixture } from "./network-settings-fixture";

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

test("apps Guard can’t check are not called unable to ask", async ({ page }) => {
  const { made, hold } = await firstRun(page, ready);
  hold.checksDown = true;
  await page.reload();
  await expect(page.getByRole("heading", { name: "Guard couldn’t check your apps" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Try it here" })).toBeVisible();
  hold.checksDown = false;
  made.settings = [];
  await page.getByRole("button", { name: "Check again" }).click();
  await expect(page.getByRole("heading", { name: "None of your apps can ask yet" })).toBeVisible();
  await page.getByRole("button", { name: "Try it here" }).click();
  await expect(page.getByLabel("Message to agents")).toBeVisible();
});

test("settings Guard can’t read are not called missing", async ({ page }) => {
  const { hold } = await firstRun(page, ready);
  hold.checksDown = "unavailable";
  await page.reload();
  await expect(page.getByRole("heading", { name: "Guard couldn’t check your apps" })).toBeVisible();
});

test("asking can still be stopped when Guard couldn’t check it", async ({ page }) => {
  const { made, hold } = await firstRun(page, ready);
  hold.askDown = true;
  await page.reload();
  await expect(page.getByRole("heading", { name: "Guard couldn’t check if your apps can ask" })).toBeVisible();
  hold.askDown = false;
  await page.getByRole("button", { name: "Check again" }).click();
  await expect(page.getByRole("heading", { name: "You’re connected. Now go ask something." })).toBeVisible();
  hold.askDown = true;
  await page.reload();
  await page.getByRole("button", { name: "Stop apps from asking" }).click();
  await expect.poll(() => made.ask.state).toBe("off");
});

test("an old answer isn’t shown as current when a later check fails", async ({ page }) => {
  const { made, hold } = await firstRun(page, ready);
  await page.getByRole("button", { name: "Stop apps from asking" }).click();
  await expect(page.getByRole("heading", { name: "Ask from the apps you already use" })).toBeVisible();
  hold.askDown = true;
  Object.assign(made.ask, { state: "on" });
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByRole("heading", { name: "Guard couldn’t check if your apps can ask" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Ask from the apps you already use" })).toBeHidden();
  await expect(page.getByRole("button", { name: "Stop apps from asking" })).toBeVisible();
  hold.askDown = false;
  await page.getByRole("button", { name: "Check again" }).click();
  await expect(page.getByRole("heading", { name: "You’re connected. Now go ask something." })).toBeVisible();
});

test("a mistyped approval on a second try changes nothing more", async ({ page }) => {
  const { made, hold, connect } = await firstRun(page, { gated: true });
  const dialog = page.getByRole("dialog");
  const approve = async (typed: string) => {
    await dialog.locator('input[type="password"]').fill(typed);
    await dialog.getByRole("button", { name: "Connect", exact: true }).click();
  };
  await page.getByRole("checkbox", { name: "Oh My Pi" }).uncheck();
  hold.failAllow = true;
  await connect.click();
  await approve(password);
  await expect(page.getByRole("alert")).toContainText("What’s done is saved");
  await page.getByRole("checkbox", { name: "Oh My Pi" }).check();
  await page.getByRole("button", { name: "Try again" }).click();
  await approve("not it");
  await expect(dialog.getByText("That didn’t match. Try again.")).toBeVisible();
  expect(made.apps).toEqual(["codex"]);
});

test("an approval Guard couldn’t check stops before anything is made", async ({ page }) => {
  const { made, hold, connect } = await firstRun(page, { gated: true });
  hold.settings = 503;
  await connect.click();
  const dialog = page.getByRole("dialog");
  await dialog.locator('input[type="password"]').fill(password);
  await dialog.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Guard couldn’t check your approval." })).toBeVisible();
  expect(made).toMatchObject({ clusters: 0, apps: [], settings: [] });
});

test("trying again confirms each app’s settings again", async ({ page }) => {
  const { made, hold, connect } = await firstRun(page);
  hold.failAllow = true;
  await connect.click();
  await expect(page.getByRole("alert")).toContainText("What’s done is saved");
  // Someone takes Guard out of one app before trying again, and it can’t go back in.
  made.settings = ["codex"];
  hold.unsafe = ["omp"];
  hold.failAllow = false;
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByRole("heading", { name: "Your Cluster is ready. Oh My Pi needs a hand." })).toBeVisible();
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
