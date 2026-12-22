import type { GuardBrowserCardV1 } from "../guard-types";
import { parseBrowserSecret } from "../mcp-call/browser-secret";
import { assert, card, item, render } from "./browser-call-fixtures";

const SITE = { origin: "https://shop.example.test", first_visit_in_task: false, left_granted_site: false };

function secretCard(over: Partial<GuardBrowserCardV1>): string {
  return render(
    item(
      "browser_type",
      { element: "Verification code", ref: "e3", text: "sample-value" },
      card({
        headline: "Claude Code wants to type a one-time code on shop.example.test",
        verb: "type",
        site: SITE,
        detail: { element_preview: "Verification code", input_kind: "text", input_length: 12, input_masked: true },
        ...over,
      }),
    ),
  );
}

// A secret card names the kind, the receiving site and a first use there (BPN-T075).
{
  const first = secretCard({ secret: { kind: "one_time_code", saved: [], first_here: true } });
  assert(first.includes('data-browser-secret="one_time_code"'), "T-BSC-1: the row names the kind of secret");
  assert(first.includes("First time on this site"), "T-BSC-2: a first use on the site is said");
  assert(first.includes("Types a one-time code on shop.example.test."), "T-BSC-3: the note leads with the receiving site");
  assert(!first.includes("sample-value"), "T-BSC-4: the typed value is never on the card");
  const again = secretCard({ secret: { kind: "one_time_code", saved: [], first_here: false } });
  assert(!again.includes("First time on this site"), "T-BSC-5: a later use does not claim to be the first");
}

// A saved secret goes by its name. The card says who types it.
{
  const saved = secretCard({ secret: { kind: "password", saved: ["shop-login"], first_here: true } });
  assert(saved.includes("Password saved as shop-login"), "T-BSC-6: the saved name is shown");
  assert(saved.includes("The agent sees only the name."), "T-BSC-7: the card says the agent does not get the value");
}

// Payment details on a site the task left for keep the red lead; a high-stakes step keeps its own.
{
  const away = { ...SITE, left_granted_site: true };
  const pay = secretCard({ site: away, secret: { kind: "payment", saved: [], first_here: true } });
  assert(pay.includes("outside the site you allowed"), "T-BSC-8: a card number away from the allowed site is called out");
  assert(pay.includes("pay with your card"), "T-BSC-9: the note says what the wrong site could do");
  const step = secretCard({
    step: { kind: "pay", agent_named: null },
    secret: { kind: "payment", saved: [], first_here: false },
  });
  assert(step.includes("pays for something or sends payment details"), "T-BSC-10: a high-stakes step leads the card");
}

// Only what Core's contract holds is read.
{
  assert(parseBrowserSecret({ kind: "seed_phrase" }) === null, "T-BSC-11: an unknown kind is not guessed");
  assert(parseBrowserSecret(null) === null, "T-BSC-12: no secret is no row");
  const read = parseBrowserSecret({ kind: "password", saved: ["shop-login", 4, "<b>x</b>"], first_here: "yes" });
  assert(read?.saved.join() === "shop-login" && read.first_here === false, "T-BSC-13: odd names and flags are dropped");
}
