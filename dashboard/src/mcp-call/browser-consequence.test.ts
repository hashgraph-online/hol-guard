import type { GuardBrowserVerbV1 } from "../guard-types";
import { browserConsequence } from "./browser-card";
import { browserSecretEntryConsequence } from "./browser-secret";
import { codeOf } from "./mcp-input";

function assert(condition: boolean, message: string): void {
  if (!condition) throw new Error(`Assertion failed: ${message}`);
}

const VERBS: GuardBrowserVerbV1[] = [
  "navigate", "read", "click", "type", "key", "select", "scroll", "screenshot", "upload", "download", "evaluate",
  "cookie_read", "cookie_write", "storage_read", "storage_write", "intercept", "permission", "tab_control", "attach", "other",
  "extension_manage", "profile_manage", "authenticator_manage", "app_install", "record", "emulate", "delegate",
  "delegate_read",
];

for (const verb of VERBS) {
  const note = browserConsequence(verb, "shop.example");
  assert(note.text.length > 0, `T-BCQ-1 ${verb}: every verb has a note`);
  assert(!note.text.includes("By its name"), `T-BCQ-2 ${verb}: a browser note never claims to read a tool name`);
  const bare = browserConsequence(verb, null);
  assert(!bare.text.includes("null"), `T-BCQ-3 ${verb}: a step with no site still reads as a sentence`);
}

for (const verb of ["cookie_read", "evaluate", "upload", "intercept"] as const) {
  assert(browserConsequence(verb, "shop.example").tone === "danger", `T-BCQ-4 ${verb}: steps that can take a sign-in or send data out are danger`);
}
for (const verb of ["extension_manage", "profile_manage", "authenticator_manage", "app_install", "record", "emulate", "delegate", "delegate_read"] as const) {
  assert(!browserConsequence(verb, "shop.example").text.startsWith("Works on"), `T-BCQ-14 ${verb}: a revision 2 verb has its own note`);
}
assert(browserConsequence("screenshot", "shop.example").tone === "calm", "T-BCQ-5: looking at a page stays calm");
const headers = browserConsequence("cookie_read", "shop.example", true, true, false, true);
assert(/sign-in headers/.test(headers.text) && /cookies/.test(headers.text) && headers.tone === "danger", "T-BCQ-15: a header read names the headers and keeps the cookie warning");
assert(/memory snapshot/.test(browserConsequence("record", "shop.example").text), "T-BCQ-16: a recording note covers traces and memory snapshots");
assert(/every page open in this browser/.test(browserConsequence("record", "shop.example").text), "T-BCQ-17: a recording note covers every open page, not only the one in view");
assert(browserConsequence("read", "shop.example").text.includes("private"), "T-BCQ-6: reading a page says it can see private content");
assert(browserConsequence("click", "shop.example").text.includes("shop.example"), "T-BCQ-7: the note names the site it acts on");
assert(/check the code below/.test(browserConsequence("evaluate", "shop.example").text), "T-BCQ-8: page code with a code panel points to it");
const hidden = browserConsequence("evaluate", "shop.example", false).text;
assert(!/below/.test(hidden) && /exact input/.test(hidden), "T-BCQ-9: page code with no code panel points to the exact input instead");
const withheld = browserConsequence("evaluate", "shop.example", false, false).text;
assert(!/below|exact input/.test(withheld) && /could not show this code/.test(withheld), "T-BCQ-10: page code with its input withheld says the code is unavailable");
const masked = browserConsequence("evaluate", "shop.example", true, false).text;
assert(/check the code below/.test(masked) && /can differ/.test(masked), "T-BCQ-11: masked page code says the shown code can differ from what runs");
assert(!/can differ/.test(browserConsequence("evaluate", "shop.example", true, true).text), "T-BCQ-12: unmasked page code keeps the plain note");

for (const [name, brk] of [["CR", "\r"], ["CRLF", "\r\n"], ["line separator", " "], ["paragraph separator", " "]] as const) {
  const shown = codeOf(`// note${brk}document.cookie`);
  assert(shown === "// note\ndocument.cookie", `T-BCQ-13 ${name}: code after a comment shows on its own line, as it runs`);
}
assert(codeOf("a\u0007b") === "a b", "T-BCQ-14: other control characters still become spaces");
const visit = browserConsequence("navigate", "shop.example");
assert(/Opens shop\.example/.test(visit.text) && /as you/.test(visit.text), "T-BCQ-15: opening a page names the site and says the visit carries the sign-in");
assert(!/buy|post|change settings/.test(visit.text), "T-BCQ-16: opening a page does not claim it can buy, post or change settings");
assert(/Opens a page/.test(browserConsequence("navigate", null).text), "T-BCQ-17: opening an unnamed page still reads as a sentence");
const scripted = browserConsequence("navigate", "shop.example", true, true, true);
assert(
  scripted.tone === "danger" && /Runs code/.test(scripted.text) && !/^Opens/.test(scripted.text),
  "T-BCQ-18: a navigation that runs page code says so instead of describing a visit",
);
assert(/buy, post or change settings/.test(scripted.text), "T-BCQ-19: running page code keeps the act-as-you warning");
const away = browserSecretEntryConsequence("password", "other.test", "left-granted-site");
assert(away.tone === "danger" && /other\.test, outside the site you allowed/.test(away.text), "T-BCQ-20: a password typed outside the allowed site is danger and names the receiving site");
assert(/sign in as you/.test(away.text), "T-BCQ-21: a password away from the allowed site says what a look-alike gets");
const known = browserSecretEntryConsequence("password", "shop.example", null);
assert(known.tone === "care" && /shop\.example/.test(known.text), "T-BCQ-22: a password on the allowed site stays care and names it");
assert(/this page/.test(browserSecretEntryConsequence("password", null, null).text), "T-BCQ-23: an unnamed site still reads as a sentence");
const fresh = browserSecretEntryConsequence("password", "sign-in.example.invalid", "first-visit");
assert(fresh.tone === "danger" && /sign-in\.example\.invalid, a site this task only just reached/.test(fresh.text), "T-BCQ-24: a password on a site first reached mid-task is danger and says so");
