import { parseBrowserCard } from "../mcp-call/browser-card";
import { assert, card, item, render } from "./browser-call-fixtures";

const visit = { url: "https://shop.example.test" };
const own = (extra: Record<string, unknown>) =>
  render(item("browser_navigate", visit, { ...card({ profile_line: "remote-debugging" }), ...extra }));

// "You asked" is shown in Core's words, and is absent for a tool that passes no request.
{
  const shown = own({ user_request: "You asked: Compare the two plans on this page" });
  assert(shown.includes("data-browser-user-request"), "the request has its own row");
  assert(shown.includes("You asked: Compare the two plans on this page"), "the row shows Core's line");
  const absent = own({});
  assert(!absent.includes("You asked"), "a tool that passes no request has no line");
  assert(!own({ user_request: "Compare the plans" }).includes("Compare the plans"), "an unmarked line is not shown");
  assert(
    parseBrowserCard({ ...card({}), user_request: "You asked: \u202eabc" })?.user_request === null,
    "a line with direction controls is dropped",
  );
}

// The setup line is shown only for a setup that turns the browser's own prompt off.
{
  const text = "permission prompt";
  assert(own({ skips_browser_prompt: true }).includes(text), "the card says the setup skips the browser's prompt");
  assert(!own({}).includes(text), "an ordinary setup has no such line");
  assert(!own({ skips_browser_prompt: "yes" }).includes(text), "only a true flag counts");
}

// A browser a provider runs says so; one on this computer has no such line.
{
  const text = "This browser runs at Browserbase, not on this computer.";
  assert(own({ runs_at: "Browserbase" }).includes(text), "the card names who runs the browser");
  assert(!own({}).includes("not on this computer"), "a browser on this computer has no such line");
}

// A click that names no page says what Guard cannot see, and never a site.
{
  const text = "Guard cannot see which site this click lands on";
  const site = { origin: null, first_visit_in_task: false, left_granted_site: false };
  assert(own({ site, site_unseen: text }).includes(text), "the site row shows Core's line");
  assert(own({ site, site_unseen: "The click lands on your bank" }).includes("Guard could not tell which site"), "other text is not shown");
}

console.log("browser own-browser card tests passed");
