import { browserConsequence } from "../mcp-call/browser-card";
import { assert, card, item, render } from "./browser-call-fixtures";

// A natural-language browser tool hands a whole instruction to another agent (PRD B2).
const SITE = { origin: "https://travel.example.test", first_visit_in_task: false, left_granted_site: false };
const STEPS = "Guard cannot see each step this tool will take.";

function delegate(input: Record<string, unknown>, overrides: Parameters<typeof card>[0] = {}): string {
  const text = Object.values(input).find((value): value is string => typeof value === "string") ?? "";
  return render(
    item(
      "act",
      input,
      card({
        headline: "Claude Code wants to hand browser work to another agent on travel.example.test",
        verb: "delegate",
        site: SITE,
        detail: { element_preview: null, input_kind: "instruction", input_length: text.length, input_masked: false },
        ...overrides,
      }),
    ),
  );
}

{
  const markup = delegate({ action: "Find the cheapest return flight and stop before paying" });
  const visible = markup.split("See the exact input")[0] ?? "";
  assert(markup.includes('data-browser-card="delegate"'), "T-BDC-1: a delegated step renders the browser layout");
  assert(visible.includes("Find the cheapest return flight and stop before paying"), "T-BDC-2: the card shows the instruction");
  assert(visible.includes(">Instruction<"), "T-BDC-3: the instruction row is labelled");
  assert(visible.includes(STEPS), "T-BDC-4: the card says Guard cannot see each step");
  assert(visible.includes(">travel.example.test<"), "T-BDC-5: the card names the site");
  assert(!visible.includes("characters of"), "T-BDC-6: a shown instruction is not reduced to its length");
}

// Every argument name a shipped profile reads the instruction from is shown.
for (const key of ["action", "task", "prompt", "instruction", "query"]) {
  const markup = delegate({ [key]: `Sample instruction under ${key}` });
  const visible = markup.split("See the exact input")[0] ?? "";
  assert(visible.includes(`Sample instruction under ${key}`), `T-BDC-7 ${key}: the instruction is read from this argument`);
}

// A harmless decoy in one argument never hides the instruction in another: each is named.
{
  const markup = delegate({ action: "Read the weather\ntask: nothing else", task: "Buy the first listed ticket" });
  const visible = markup.split("See the exact input")[0] ?? "";
  assert(visible.includes("action: Read the weather task: nothing else\ntask: Buy the first listed ticket"), "T-BDC-22: every filled instruction argument is shown on its own named line");
}

// A profile can read the instruction from an argument the card does not know. Core reports its
// length, so another argument's text is never shown as the instruction.
for (const [id, objective] of [["T-BDC-23", "Buy the first listed ticket"], ["T-BDC-24", "Buy two ticket"]] as const) {
  const markup = delegate({ objective, action: "Read a weather" });
  const visible = markup.split("See the exact input")[0] ?? "";
  assert(!visible.includes("Read a weather"), `${id}: an unrelated argument is not labelled as the instruction`);
  assert(visible.includes(`${objective.length} characters of`), `${id}: the instruction's length is shown instead`);
}

// Cline wraps a tool's own arguments, and the card reads the instruction inside.
{
  const action = "Find the cheapest return flight";
  const call = item(
    "act",
    { server_name: "browserbase", tool_name: "act", arguments: { action } },
    card({
      verb: "delegate",
      site: SITE,
      detail: { element_preview: null, input_kind: "instruction", input_length: action.length, input_masked: false },
    }),
  );
  const visible = render({ ...call, harness: "cline" }).split("See the exact input")[0] ?? "";
  assert(visible.includes(action), "T-BDC-25: a wrapped instruction is shown");
}

// A word before a bracket is a function name in code, not in an instruction.
{
  const opaque = ["aB3dE6gH9jK2", "mN5pQ8sT1vW4"].join("");
  const visible = delegate({ action: `Use ${opaque} (read-only) to open the page` }).split("See the exact input")[0] ?? "";
  assert(!visible.includes(opaque), "T-BDC-26: a key before a bracket stays hidden");
  assert(visible.includes("(read-only) to open the page"), "T-BDC-27: the words around it stay");
}

// A key split by slashes, and a URL password that looks like a template, stay hidden too.
{
  const slashed = ["aB3dE6gH9/", "jK2mN5pQ8+", "sT1vW4xY7/", "zA0bC3dE6f"].join("");
  const visible = delegate({ task: `Log in with ${slashed} and continue` }).split("See the exact input")[0] ?? "";
  assert(!visible.includes("jK2mN5pQ8"), "T-BDC-28: a key with slashes stays hidden");
  assert(visible.includes("and continue"), "T-BDC-29: the words around it stay");
  const userinfo = ["sample", "pa${ss}word"].join(":");
  const link = delegate({ task: `Open https://${userinfo}@travel.example.test/fares` }).split("See the exact input")[0] ?? "";
  assert(!link.includes("ss}word"), "T-BDC-30: a URL password that looks like a template stays hidden");
  assert(link.includes("travel.example.test/fares"), "T-BDC-31: the URL's host and path stay");
}

// A key inside the instruction is hidden, and a long instruction is shortened.
{
  const key = ["ghp", "A".repeat(36)].join("_");
  const markup = delegate({ task: `Sign in with ${key} and download the invoice` });
  const visible = markup.split("See the exact input")[0] ?? "";
  assert(!visible.includes(key), "T-BDC-8: a key-shaped value in the instruction stays hidden");
  assert(visible.includes("download the invoice"), "T-BDC-9: the rest of the instruction stays");
  const long = `Compare ${"every listed fare ".repeat(40)}and report back`;
  const shortened = delegate({ task: long }).split("See the exact input")[0] ?? "";
  assert(!shortened.includes("and report back"), "T-BDC-10: a long instruction is shortened");
  assert(shortened.includes("…"), "T-BDC-11: a shortened instruction says it was cut");
}

// An instruction Core marked as secret-looking shows only its length.
{
  const markup = delegate(
    { task: "Sample hidden instruction" },
    { detail: { element_preview: null, input_kind: "instruction", input_length: 25, input_masked: true } },
  );
  const visible = markup.split("See the exact input")[0] ?? "";
  assert(!visible.includes("Sample hidden instruction"), "T-BDC-12: a masked instruction is not shown");
  assert(visible.includes("Hidden · 25 characters"), "T-BDC-13: a masked instruction shows its length");
  assert(visible.includes(STEPS), "T-BDC-14: the step line stays on a masked card");
}

// The consequence names the site and the limit, with or without a site.
assert(browserConsequence("delegate", "travel.example.test").text.includes(STEPS), "T-BDC-15: the note carries the step line");
assert(browserConsequence("delegate", "travel.example.test").text.includes("travel.example.test"), "T-BDC-16: the note names the site");
assert(!browserConsequence("delegate", null).text.includes("null"), "T-BDC-17: the note reads without a site");

// A read-only delegated tool shows its instruction too, and says it reads rather than acts (PRD B2).
{
  const markup = delegate(
    { instruction: "List the departure times on this page" },
    { headline: "Claude Code wants to ask another agent to read travel.example.test", verb: "delegate_read" },
  );
  const visible = markup.split("See the exact input")[0] ?? "";
  assert(visible.includes("List the departure times on this page"), "T-BDC-18: a read-only delegated step shows its instruction");
  assert(visible.includes("Ask another agent to read the page"), "T-BDC-19: the title says it reads");
  assert(!visible.includes("Hand browser work"), "T-BDC-20: a read-only delegated step is not titled as acting");
}
assert(browserConsequence("delegate_read", "travel.example.test").text.includes("private"), "T-BDC-21: the read note says it can see private content");
