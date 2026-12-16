import { explainBrowserCard, parseBrowserCard } from "./browser-card";
import { browserStepConsequence, parseBrowserStep } from "./browser-step";

function assert(condition: boolean, message: string): void {
  if (!condition) throw new Error(`Assertion failed: ${message}`);
}

const KINDS = ["pay", "delete", "send", "sign_in", "grant_access", "security_setting", "install"] as const;

for (const kind of KINDS) {
  const step = parseBrowserStep({ kind, agent_named: "Confirm" });
  assert(step !== null && step.kind === kind, `T-BST-1 ${kind}: every step kind parses`);
  const note = browserStepConsequence(step!, "repo.example");
  assert(note.tone === "danger", `T-BST-2 ${kind}: a high-stakes step is danger`);
  assert(note.text.includes("A site grant never covers it"), `T-BST-3 ${kind}: the note says why the grant did not cover it`);
}

assert(parseBrowserStep({ kind: "wire_money" }) === null, "T-BST-4: an unknown kind is dropped, not guessed");
assert(parseBrowserStep(null) === null, "T-BST-5: a routine card has no step");

const named = browserStepConsequence({ kind: "delete", agent_named: "Delete this repository" }, "repo.example");
assert(
  named.text.includes('The agent describes this button as "Delete this repository"'),
  "T-BST-6: the element name is quoted as the agent's description",
);
assert(named.text.includes("did not check that against the page"), "T-BST-7: the note does not claim Guard read the page");
const unnamed = browserStepConsequence({ kind: "grant_access", agent_named: null }, null);
assert(!unnamed.text.includes("describes") && !unnamed.text.includes("null"), "T-BST-8: no name, no quote");

const long = parseBrowserStep({ kind: "pay", agent_named: "x".repeat(200) });
assert(long !== null && long.agent_named !== null && long.agent_named.length === 80, "T-BST-9: a long name is cut");

const hidden = parseBrowserStep({ kind: "pay", agent_named: "Pay\u202e \u200bnow\u2069" });
assert(hidden?.agent_named === "Pay now", "T-BST-15: characters that reorder or hide text are dropped");
assert(parseBrowserStep({ kind: "pay", agent_named: "\u202e\u200b" })?.agent_named === null, "T-BST-16: a name of only hidden characters is no name");
assert(!named.text.includes("each time"), "T-BST-17: the note does not promise to ask again after an Always allow");

const card = parseBrowserCard({
  headline: "The agent wants to click on repo.example",
  verb: "click",
  site: { origin: "https://repo.example" },
  profile_line: "isolated",
  detail: { element_preview: "Delete this repository" },
  risk_chips: [],
  provider_findings: [],
  choices: ["allow_once", "always_allow", "deny"],
  steps: [],
  step: { kind: "delete", agent_named: "Delete this repository" },
});
assert(card !== null && card.step?.kind === "delete", "T-BST-10: the card keeps its step");
const body = explainBrowserCard(card!, { connector: "Playwright", input: null });
assert(body.consequence?.text.includes("deletes something") === true, "T-BST-11: the card leads with the step note");
assert(body.facts.some((fact) => fact.label === "The agent calls it"), "T-BST-12: the element fact is attributed to the agent");

const routine = parseBrowserCard({ ...card!, step: undefined });
assert(routine !== null && routine.step === null, "T-BST-13: a card without a step parses as routine");
const routineBody = explainBrowserCard(routine!, { connector: "Playwright", input: null });
assert(routineBody.facts.some((fact) => fact.label === "On"), "T-BST-14: a routine click keeps the plain element fact");

const withAddress = (address: unknown) =>
  parseBrowserCard({ ...card!, site: { origin: "https://repo.example", address } })?.site.address ?? null;
assert(withAddress("https://repo.example/settings?tab=[redacted]") === "https://repo.example/settings?tab=[redacted]", "T-BST-15: a page address under the origin is kept");
assert(withAddress("https://repo.example/") === null, "T-BST-16: an address that adds nothing to the origin is dropped");
assert(withAddress("https://repo.example.other.test/settings") === null, "T-BST-17: an address on another host is dropped");
assert(withAddress("https://repo.example/a\u202Efdp.exe") === null, "T-BST-18: an address with a direction control is dropped");
assert(withAddress(42) === null, "T-BST-19: a non-text address is dropped");

console.log("browser-step tests passed");
