// Run just after sending a synthetic request to two linked inboxes and a local
// app on the installed alpha. Let a routine policy refresh occur before the
// first agent answers. This observer never sends a request to an agent.
// node scripts/cluster-handoff-installed.mjs "Sample team" "Example 123."
import { chromium } from "@playwright/test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const [, , team, prefix] = process.argv;
assert(team && prefix, "Provide a test team and a unique synthetic message prefix.");
const home = process.env.HOL_GUARD_HOME || join(homedir(), ".hol-guard");
const generation = () => JSON.parse(
  readFileSync(join(home, "native-runtime", "policy-snapshot-v3.json"), "utf8"),
).snapshot.generation;
let stage = "open the installed alpha";
const browser = await chromium.launch();
try {
  const cli = (...args) => execFileSync("hol-guard", args, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
  assert(/a\d+$/.test(cli("--version").trim()));
  const url = new URL(JSON.parse(cli("desktop", "bootstrap", "--json")).dashboard.sessionUrl);
  assert(url.origin === "http://127.0.0.1:" + url.port && !url.username && !url.password);
  url.pathname = "/clusters";
  const page = await browser.newPage();
  const read = () => page.waitForResponse(response =>
    response.ok() && response.url() === url.origin + "/v1/context-assistance/workspace" &&
    response.request().postDataJSON()?.input?.action === "cluster_thread",
  );
  await page.goto(url.href);
  stage = "find the first accepted delivery";
  const [initial] = await Promise.all([read(), page.getByText(team, { exact: true }).first().click()]);
  const first = (await initial.json()).result.thread;
  assert(first.message.startsWith(prefix) && first.relayed && !first.ended && !first.replies.length);
  const apps = first.participants;
  assert(apps.length === 3 && new Set(apps).size === 3);
  assert(apps.every((app, i) => app.startsWith("inbox:") === (i < 2)));
  const start = generation();
  assert(Number.isSafeInteger(start));
  stage = "observe a refresh while waiting for the first reply";
  console.log("First inbox accepted. Watching the same conversation.");
  const conversation = page.getByRole("region", { name: "Group conversation" });
  let refreshed = false;
  let count = 0;
  while (Date.now() < Date.parse(first.inbox_until)) {
    const thread = (await (await read()).json()).result.thread;
    assert(thread.thread_id === first.thread_id);
    assert(!thread.ended || thread.next === null);
    assert.deepEqual(thread.participants, apps);
    const replies = thread.replies;
    assert(replies.length >= count && replies.length <= apps.length);
    assert(replies.every((reply, i) => reply.app === apps[i] && reply.text.trim()));
    assert.equal(thread.next, apps[replies.length] ?? null);
    if (!refreshed && !replies.length && generation() > start) {
      refreshed = true;
      stage = "deliver the second turn after refresh";
      console.log("Refresh observed before the first reply.");
    }
    if (replies.length > count) {
      assert(refreshed);
      count = replies.length;
      console.log("Replies in order", count);
    }
    if (count === apps.length) break;
  }
  assert.equal(count, apps.length);
  stage = "show the final reply";
  await conversation.getByText("Everyone replied", { exact: true }).waitFor();
  console.log("All three replies returned to the original conversation.");
} catch {
  // Browser errors can include private content and the bootstrap URL.
  console.error("Could not " + stage + ".");
  process.exitCode = 1;
} finally {
  await browser.close();
}
