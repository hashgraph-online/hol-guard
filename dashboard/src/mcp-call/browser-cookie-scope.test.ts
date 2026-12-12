import { cookieFacts, NO_COOKIE_SITE, UNREAD_COOKIE_SITE, UNUSUAL_COOKIE_NAME } from "./browser-cookie-scope";

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(message);
  }
}

function value(facts: { key?: string; value: string }[], key: string): string | undefined {
  return facts.find((fact) => fact.key === key)?.value;
}

const PAGE = "https://shop.example.test";

const set = cookieFacts("cookie_write", { name: "session_id", value: "sample-secret-value", domain: "bank.example.test" }, PAGE);
assert(value(set, "browser_cookie_names") === "session_id", "T-BCK-1: the cookie name is shown");
assert(
  value(set, "browser_cookie_sites") === "bank.example.test, not the open page's site",
  "T-BCK-2: a cookie for another site than the open page says so",
);
assert(!JSON.stringify(set).includes("sample-secret-value"), "T-BCK-3: the cookie value is never shown");

const clear = cookieFacts("cookie_write", {}, PAGE);
assert(value(clear, "browser_cookie_sites") === NO_COOKIE_SITE, "T-BCK-4: a call naming no site may cover every site");
assert(value(clear, "browser_cookie_names") === undefined, "T-BCK-5: no name, no cookie row");

const list = cookieFacts("cookie_read", null, null);
assert(
  value(list, "browser_cookie_sites") === UNREAD_COOKIE_SITE,
  "T-BCK-6: a cookie call whose input Guard never saw reads as an unknown scope",
);
const empty = cookieFacts("cookie_read", {}, null);
assert(value(empty, "browser_cookie_sites") === NO_COOKIE_SITE, "T-BCK-6b: a real empty input names no site");
const mixed = cookieFacts("cookie_read", { cookies: [..."abc", "dd".repeat(40), "ee".repeat(40)].map((name) => ({ name })) }, null);
assert(value(mixed, "browser_cookie_names") === "a, b, c and 2 cookies with unusual names", "T-BCK-21: unusual names keep their count beside plain ones");
const crowd = cookieFacts("cookie_read", { cookies: [..."abcd", "dd".repeat(40), "ee".repeat(40), "ff".repeat(40), "gg".repeat(40)].map((name) => ({ name })) }, null);
assert(value(crowd, "browser_cookie_names") === "a, b, c and 5 more", "T-BCK-22: and N more counts every cookie left out");

const many = cookieFacts(
  "cookie_write",
  {
    cookies: [
      { name: "a", url: "https://one.example.test/x" },
      { name: "b", domain: ".two.example.test" },
      { name: "c", domain: "three.example.test" },
      { name: "d", domain: "four.example.test" },
    ],
  },
  null,
);
assert(value(many, "browser_cookie_names") === "a, b, c and 1 more", "T-BCK-7: a cookie list shows three names and a count");
assert(
  value(many, "browser_cookie_sites") === "one.example.test, two.example.test and its subdomains, three.example.test and 1 more",
  "T-BCK-8: each cookie's own site is read, a leading dot names the subdomains",
);

const same = cookieFacts("cookie_write", { name: "pref", domain: "shop.example.test" }, PAGE);
assert(value(same, "browser_cookie_sites") === "shop.example.test", "T-BCK-9: the open page's own site is plain");

const odd = cookieFacts("cookie_write", { name: "<b>x</b>", domain: "bad host/x" }, null);
assert(value(odd, "browser_cookie_names") === UNUSUAL_COOKIE_NAME, "T-BCK-10: an odd cookie name is not echoed");
assert(value(odd, "browser_cookie_sites") === NO_COOKIE_SITE, "T-BCK-11: a malformed domain names no site");

assert(cookieFacts("click", { name: "x", domain: "a.example.test" }, PAGE).length === 0, "T-BCK-12: other steps get no cookie rows");
assert(cookieFacts("storage_write", { name: "x" }, PAGE).length === 0, "T-BCK-13: site storage is the page's own, no cookie rows");

const parent = cookieFacts("cookie_write", { name: "pref", domain: ".example.test" }, PAGE);
assert(
  value(parent, "browser_cookie_sites") === "example.test and its subdomains",
  "T-BCK-14: a leading-dot parent of the open page is not another site",
);
const sibling = cookieFacts("cookie_write", { name: "pref", domain: "example.test" }, PAGE);
assert(
  value(sibling, "browser_cookie_sites") === "example.test, not the open page's site",
  "T-BCK-15: a parent host without a leading dot does not reach the open page",
);

console.log("browser-cookie-scope tests passed");

const wrappedCookie = { server_name: "playwright", tool_name: "browser_cookie_set", arguments: { name: "sid", domain: "bank.example.test" } };
const cline = cookieFacts("cookie_write", wrappedCookie, null, false, "cline");
assert(value(cline, "browser_cookie_names") === "sid" && value(cline, "browser_cookie_sites") === "bank.example.test", "T-BCK-16: a Cline call's own arguments are read");
const native = cookieFacts("cookie_write", { ...wrappedCookie, name: "pref", domain: "shop.example.test" }, null, false, "claude-code");
assert(value(native, "browser_cookie_names") === "pref", "T-BCK-16b: another app's look-alike wrapper fields do not replace its own arguments");
const cdp = cookieFacts("cookie_write", { method: "Network.setCookie", params: { name: "sid", domain: "bank.example.test", value: "x" } }, null);
assert(value(cdp, "browser_cookie_names") === "sid" && value(cdp, "browser_cookie_sites") === "bank.example.test", "T-BCK-17: a CDP call's params are read");
const unread = cookieFacts("cookie_read", null, null, true);
assert(unread.length === 1 && value(unread, "browser_cookie_sites") !== NO_COOKIE_SITE && /could not read/.test(value(unread, "browser_cookie_sites") ?? ""), "T-BCK-18: unread input is an unknown scope, not no site");
const long = (c: string) => c.repeat(70);
const odds = cookieFacts("cookie_read", { cookies: ["a", "b", "c", "d"].map((c) => ({ name: long(c) })) }, null);
assert(value(odds, "browser_cookie_names") === "4 cookies with unusual names", "T-BCK-19: distinct unusual names keep their count");
assert(!/aaaa/.test(JSON.stringify(odds)), "T-BCK-20: unusual names are never shown");
