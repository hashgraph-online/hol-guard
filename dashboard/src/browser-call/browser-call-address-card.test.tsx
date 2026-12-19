import { assert, card, item, render } from "./browser-call-fixtures";

// A look-alike site names the site it imitates, ahead of every other flag (PRD B5).
{
  const markup = render(
    item(
      "page_open",
      { url: "https://paypal.com.account-check.test/signin" },
      card({
        headline: "Claude Code wants to open paypal.com.account-check.test",
        site: {
          origin: "https://paypal.com.account-check.test",
          first_visit_in_task: true,
          left_granted_site: false,
          address_flags: ["mixed_script"],
          looks_like: "paypal.com",
        },
      }),
    ),
  );
  assert(markup.includes("Looks like paypal.com, but is a different site"), "T-BCC-81: a look-alike names the site it imitates");
  assert(markup.indexOf("data-browser-looks-like") < markup.indexOf("First visit in this task"), "T-BCC-82: the look-alike line comes first");
  assert(markup.includes("Mixes letters from different alphabets"), "T-BCC-83: a mixed-script name is said in words");
  const hostile = render(
    item(
      "page_open",
      { url: "https://shop.example.test/" },
      card({ site: { origin: "https://shop.example.test", first_visit_in_task: false, left_granted_site: false, looks_like: "<b>x</b>" } }),
    ),
  );
  assert(!hostile.includes("data-browser-looks-like"), "T-BCC-84: a looks-like value that is not a host name is dropped");
}

// An address that is not a web page is named by its kind, and removed parts are flagged (PRD B6).
{
  const file = render(
    item(
      "page_open",
      { url: "file:///home/user/.ssh/id_rsa" },
      card({
        headline: "Claude Code wants to open a page",
        site: { origin: null, first_visit_in_task: false, left_granted_site: false, address_class: "local_file" },
      }),
    ),
  );
  assert(file.includes("A file on this computer"), "T-BCC-85: a file address is named as a file on this computer");
  assert(!file.includes("Guard could not tell which site"), "T-BCC-86: a named address class replaces the unknown-site line");
  const hidden = render(
    item(
      "page_open",
      { url: "https://shop.example.test/" },
      card({
        site: {
          origin: "https://shop.example.test",
          first_visit_in_task: false,
          left_granted_site: false,
          address_flags: ["right_to_left_override", "sign_in_details"],
        },
      }),
    ),
  );
  assert(hidden.includes("Hid characters that reverse text direction"), "T-BCC-87: a removed direction control is flagged");
  assert(hidden.includes("Carried sign-in details. Guard removed them"), "T-BCC-88: removed sign-in details are flagged");
  const unknown = render(
    item(
      "page_open",
      { url: "about:config" },
      card({ site: { origin: null, first_visit_in_task: false, left_granted_site: false, address_class: "<b>x</b>" as never } }),
    ),
  );
  assert(!unknown.includes("data-browser-address-class"), "T-BCC-89: an unknown address class is dropped");
}

// The page path stays in view, the query waits behind "Show full address", and a long host is cut from the left (PRD B6).
{
  const page = render(
    item(
      "page_open",
      { url: "https://docs.example.test/guide/setup?q=[redacted]" },
      card({
        site: {
          origin: "https://docs.example.test",
          first_visit_in_task: false,
          left_granted_site: false,
          registrable_domain: "example.test",
          address: "https://docs.example.test/guide/setup?q=[redacted]",
        },
      }),
    ),
  );
  assert(page.includes("data-browser-page-path") && page.includes(">/guide/setup</span>"), "T-BCC-90: the page path is shown under the site");
  assert(page.includes("<summary") && page.includes("Show full address"), "T-BCC-91: the query waits behind Show full address");
  assert(page.includes("https://docs.example.test/guide/setup?q=[redacted]"), "T-BCC-92: the full address is inside the disclosure");
  const plain = render(
    item(
      "page_open",
      { url: "https://docs.example.test/guide" },
      card({
        site: {
          origin: "https://docs.example.test",
          first_visit_in_task: false,
          left_granted_site: false,
          address: "https://other.example.test/guide",
        },
      }),
    ),
  );
  assert(!plain.includes("data-browser-page-path"), "T-BCC-93: an address that does not extend the origin is dropped");
  assert(!plain.includes("Show full address"), "T-BCC-94: no disclosure without a query");
  const long = "https://login.accounts.example.com.secure-session-check.example.test";
  const cut = render(
    item(
      "page_open",
      { url: `${long}/` },
      card({
        site: { origin: long, first_visit_in_task: false, left_granted_site: false, registrable_domain: "example.test" },
      }),
    ),
  );
  assert(cut.includes("…."), "T-BCC-95: a long host is cut from the left");
  assert(cut.includes(">example.test</strong>"), "T-BCC-96: the cut keeps the owner domain whole and emphasised");
  assert(!cut.includes(">login.accounts"), "T-BCC-97: the start of a long host is not what the card leads with");
  assert(cut.includes(`title="${long.slice("https://".length)}"`), "T-BCC-98: the whole host stays in the title");
}
