import { assert, card, item, render } from "./browser-call-fixtures";
import type { GuardBrowserCallFactsV1 } from "../guard-types";
import { parseCallFacts } from "./browser-call-facts";

/** The card as Core sends it: the page parses these facts itself. */
const detail = { element_preview: null, input_kind: null, input_length: null, input_masked: false } as const;
const shown = (facts: unknown) =>
  render(item("page_run", {}, card({ detail: { ...detail, facts: facts as GuardBrowserCallFactsV1 } })));

// A script lists what it names; a scan that found nothing never reads as safe.
{
  const listed = shown({ script_touches: ["cookies", "request"] });
  assert(listed.includes("This script touches") && listed.includes("Cookies") && listed.includes("Sends requests"), "T-BCF-01: names what the script touches");
  const none = shown({ script_touches: [] });
  assert(none.includes("A script can hide them"), "T-BCF-02: an empty scan says what it can't tell");
  assert(!shown(undefined).includes("data-browser-script-touches"), "T-BCF-03: a call with no script has no script line");
  assert(shown({ script_touches: ["later_kind"] }).includes("Something this page can"), "T-BCF-04: an unknown kind is not an empty scan");
}

// A permission shows by its plain name; an unknown one still shows.
{
  const camera = shown({ permissions: ["camera", "location"] });
  assert(camera.includes("Camera") && camera.includes("Location"), "T-BCF-05: permissions show by plain name");
  assert(parseCallFacts({ facts: { permissions: ["later_kind"] } }).facts?.permissions?.[0] === "other", "T-BCF-06: an unknown permission is one Guard can't name");
  assert(parseCallFacts({ facts: { permissions: ["constructor"] } }).facts?.permissions?.[0] === "other", "T-BCF-07: an inherited property is no permission");
}

// A sign-in file names itself, says what holding it means and counts its sites.
{
  const load = shown({ sign_in_file: { use: "load", file: { name: "state.json" }, sites: 2 } });
  assert(load.includes("state.json") && load.includes("Holds data for 2 sites"), "T-BCF-08: a loaded file counts its sites");
  const save = shown({ sign_in_file: { use: "save" } });
  assert(save.includes("Anyone with this file is signed in"), "T-BCF-09: a saved file says what holding it means");
  assert(save.includes("The browser tool picks the file name"), "T-BCF-10: a missing file name is said");
  assert(parseCallFacts({ facts: { sign_in_file: { use: "copy" } } }).facts === undefined, "T-BCF-11: an unknown use is dropped");
}

// A file name can't use direction marks to look like another file.
{
  const disguised = shown({ sign_in_file: { use: "load", file: { name: "state\u202egpj.json" } } });
  assert(!disguised.includes("\u202e") && disguised.includes("\\u202e"), "T-BCF-12: a direction mark in a file name shows as text");
}

// A script Guard stored only in part never reads as fully scanned.
{
  const empty = shown({ script_touches: [], script_partial: true });
  assert(empty.includes("Guard read only part of this script"), "T-BCF-13: a cut script says so");
  assert(!empty.includes("Guard found no cookies"), "T-BCF-14: a cut script never reads as an empty scan");
  const named = shown({ script_touches: ["cookies"], script_partial: true });
  assert(named.includes("Cookies") && named.includes("Guard read only part"), "T-BCF-15: a cut script still lists what was found");
}

// A page's own tool shows the name the call gives, and says that the page wrote it.
{
  const named = shown({ page_tool: { name: "search_docs" } });
  assert(named.includes("search_docs"), "T-BCF-16: the tool's name shows");
  assert(named.includes("The page wrote this tool") && named.includes("Guard can&#x27;t check it"), "T-BCF-17: the name and hint read as the page's claim");
  assert(shown({ page_tool: {} }).includes("no name Guard can show"), "T-BCF-18: a missing name is said");
  const disguised = shown({ page_tool: { name: "read\u202eetirw" } });
  assert(!disguised.includes("\u202e") && disguised.includes("\\u202e"), "T-BCF-19: a direction mark in a tool name shows as text");
  assert(parseCallFacts({ facts: { page_tool: "search_docs" } }).facts === undefined, "T-BCF-20: a tool that is no record is dropped");
}
