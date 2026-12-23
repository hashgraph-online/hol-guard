import { readFileSync } from "node:fs";
import type { GuardBrowserCardV1 } from "../guard-types";
import { parseBrowserCard } from "../mcp-call/browser-card";
import { decisionButtonLabels } from "../review-decision-labels";
import { assert, card, item, render } from "./browser-call-fixtures";

// Words the card never shows (PRD 11.1). Kept in step with guard-command's browser_card_text.rs.
const BANNED = ["origin", "profile", "cdp", "protocol", "session-site", "registrable", "mcp", "payload"];

function problems(headline: string, line: string, label: string): string[] {
  const found: string[] = [];
  if (headline.split(/\s+/).filter(Boolean).length > 12) found.push(`headline too long: ${headline}`);
  if (!line.startsWith("If you allow: ")) found.push(`no If-you-allow line: ${line}`);
  if (!label.startsWith("Always allow ")) found.push(`label does not say Always allow: ${label}`);
  for (const text of [headline, line, label]) {
    for (const word of text.toLowerCase().split(/[^a-z0-9-]+/)) {
      if (BANNED.includes(word) || BANNED.includes(word.replace(/s$/, ""))) found.push(`banned word "${word}" in: ${text}`);
    }
  }
  return found;
}

// Every card Core projects in the shared vectors passes the text lint after the dashboard parses it.
{
  const vectors = JSON.parse(
    readFileSync(new URL("../../../tests/fixtures/browser_drivers/card_vectors.json", import.meta.url), "utf8"),
  ) as { vectors: { card?: unknown }[] };
  let checked = 0;
  for (const vector of vectors.vectors) {
    if (vector.card === undefined) continue;
    const parsed = parseBrowserCard(vector.card);
    assert(parsed !== null, "T-BCT-1: every vector card parses");
    const found = problems(parsed!.headline, parsed!.if_you_allow ?? "", parsed!.always_allow_label ?? "");
    assert(found.length === 0, `T-BCT-2: vector card text passes the lint: ${found.join("; ")}`);
    checked += 1;
  }
  assert(checked === 11, `T-BCT-3: all eleven vector cards were checked, not ${checked}`);
}

// The lint itself catches each rule.
{
  const line = "If you allow: the browser opens this page. Guard still checks each later step.";
  assert(problems("Codex wants to change the MCP profiles", line, "Always allow this step").length === 2, "T-BCT-4: jargon is caught");
  assert(problems("Codex wants one two three four five six seven eight nine ten eleven", line, "Always allow this step").length === 1, "T-BCT-5: a long headline is caught");
}

// The parser keeps only lines that start as Core writes them and hold no control characters.
{
  const base = card({}) as unknown as Record<string, unknown>;
  const good = parseBrowserCard({
    ...base,
    if_you_allow: "If you allow: this one delete step happens. Other delete steps will ask again.",
    always_allow_label: "Always allow delete steps on app.example.test",
  });
  assert(good?.always_allow_label === "Always allow delete steps on app.example.test", "T-BCT-6: a scoped label is kept");
  const forged = parseBrowserCard({ ...base, if_you_allow: "Allowed already", always_allow_label: "Always allow‮ everything" });
  assert(forged?.if_you_allow === null && forged?.always_allow_label === null, "T-BCT-7: forged or control-character text is dropped");
  // A full-length host name (253 characters) keeps both lines.
  const host = `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(56)}.test`;
  const long = parseBrowserCard({
    ...base,
    if_you_allow: `If you allow: the password is sent to ${host}. Guard still checks each later step.`,
    always_allow_label: `Always allow uploading files on ${host}`,
  });
  assert(host.length === 253 && long?.if_you_allow?.includes(host) === true, "T-BCT-8b: a long-host password line is kept");
  assert(long?.always_allow_label?.endsWith(host) === true, "T-BCT-8c: a long-host upload label is kept");
  const missing = parseBrowserCard(base);
  assert(missing?.if_you_allow === null && missing?.always_allow_label === null, "T-BCT-8: a card whose lines are absent or dropped still parses, with no line");
}

// The card shows the If-you-allow line, and the Always button names what it saves.
{
  const scoped: Partial<GuardBrowserCardV1> = {
    if_you_allow: "If you allow: this one delete step happens. Other delete steps will ask again.",
    always_allow_label: "Always allow delete steps on app.example.test",
  };
  const durableOffer = {
    eligible: true, server_name: "playwright", server_identity_hash: "sha256-binding", category: "browser_interaction",
    verb: "click", allowed_targets: ["exact", "site-verb"], allowed_durations: ["once", "always"],
  };
  const request = {
    ...item("click", { element: "Delete" }, card(scoped)),
    exact_action_persistence_eligible: true,
    temporary_mcp_approval: durableOffer,
  };
  const markup = render(request);
  assert(markup.includes("data-browser-if-you-allow"), "T-BCT-9: the card renders the If-you-allow line");
  assert(markup.includes("Other delete steps will ask again."), "T-BCT-10: the line says what still asks");
  const labels = (rememberExactAction: boolean) =>
    decisionButtonLabels({ item: request, allowScope: "artifact", blockScope: "artifact", rememberExactAction, watchOnlyObservation: false, simpleMcp: true });
  assert(labels(true).allowLabel === "Always allow delete steps on app.example.test", "T-BCT-11: the Always button names its scope");
  assert(labels(false).allowLabel === "Allow once", "T-BCT-12: the default button allows once");
  // Without the durable site grant on offer, Always saves the exact call, so the label says so.
  const exactOnly = { ...request, temporary_mcp_approval: undefined };
  assert(
    decisionButtonLabels({ item: exactOnly, allowScope: "artifact", blockScope: "artifact", rememberExactAction: true, watchOnlyObservation: false, simpleMcp: true }).allowLabel === "Always allow this call",
    "T-BCT-11b: no durable site grant, no site-wide label",
  );
  assert(labels(false).blockLabel === "Don't allow", "T-BCT-12b: the block button says Don't allow");
  const plain = { ...item("click", { element: "Delete" }, card({})), exact_action_persistence_eligible: true };
  assert(!render(plain).includes("data-browser-if-you-allow"), "T-BCT-13: a card with no line to show renders no empty line");
}

console.log("browser card text tests passed");
