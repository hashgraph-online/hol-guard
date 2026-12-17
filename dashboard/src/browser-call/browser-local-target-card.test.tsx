import { assert, card, item, render } from "./browser-call-fixtures";

// A navigation with no web site shows what it opens on the rendered card, not only in the explanation.
{
  const open = (url: string) =>
    render(
      item(
        "page_open",
        { url },
        card({ site: { origin: null, first_visit_in_task: false, left_granted_site: false } }),
      ),
    );

  const file = open("file:///home/sample/project/.%65nv");
  assert(file.includes('data-browser-fact="browser_local_file"'), "T-BLC-1: a local file gets its own row");
  assert(file.includes(">Local file<"), "T-BLC-1b: the row is named Local file");
  assert(file.includes("/home/sample/project/.env"), "T-BLC-1c: the row shows the decoded path");

  const code = open("javascript:fetch('/api/items')");
  assert(code.includes('data-browser-fact="browser_local_code"'), "T-BLC-2: code in the address gets its own row");
  assert(code.includes(">Runs code<"), "T-BLC-2b: the row is named Runs code");

  const page = open("data:text/html,<h1>sample</h1>");
  assert(page.includes('data-browser-fact="browser_local_page"'), "T-BLC-3: a page written into the address gets a row");

  // A decoded right-to-left override would reverse the shown extension, so the row writes it out.
  const flipped = open("file:///tmp/invoice%E2%80%AEfdp.exe");
  assert(flipped.includes("/tmp/invoice\\u202efdp.exe"), "T-BLC-5: a bidi control in a local path is shown escaped");

  // A decoded line break ends a comment, so the code after it keeps its own visible line.
  const hidden = open("javascript:// harmless%0Aalert(1)");
  const codeRow = hidden.slice(hidden.indexOf('data-browser-fact="browser_local_code"'));
  assert(codeRow.includes("whitespace-pre-wrap") && codeRow.includes("harmless↵\nalert(1)"), "T-BLC-6: a line break in run code stays a marked break");
  const returned = open("javascript:// harmless%0Dalert(1)");
  const crRow = returned.slice(returned.indexOf('data-browser-fact="browser_local_code"'));
  assert(crRow.includes("harmless↵\nalert(1)"), "T-BLC-8: a lone carriage return in run code stays a marked break");
  const tabbed = open("file:///tmp/a%09b.txt");
  assert(tabbed.includes("/tmp/a\\u0009b.txt"), "T-BLC-7: other control characters in a local path are shown escaped");

  const web = render(item("page_open", { url: "https://shop.example.test/" }, card({})));
  assert(!web.includes("data-browser-fact=\"browser_local_"), "T-BLC-4: a web page shows no local-target row");
}
