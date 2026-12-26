import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { normalizePasswords, passwordUse, suggestedName } from "./browser-area-passwords";
import { PasswordForm, PasswordsSection } from "./browser-area-passwords-section";

const listed = normalizePasswords({
  secrets: [
    { name: "shop", site: "https://shop.example.test", placeholder: "{{guard:shop}}", approved: false, sign_in: true },
    { name: "older", site: "https://older.example.test", placeholder: "{{guard:older}}", approved: false },
    { name: "used", site: "https://used.example.test", placeholder: "{{guard:used}}", approved: true, sign_in: "yes" },
    { site: "https://nameless.example.test" },
  ],
});
assert.ok(listed);
const passwords = listed;
assert.equal(passwords.length, 3, "a row with no name is dropped");
assert.equal(normalizePasswords(null), null);
assert.equal(normalizePasswords({ secrets: "no" }), null);

// A password saved before the choice existed is never shown, or treated, as if it had it.
assert.deepEqual(passwords.map(passwordUse), [
  "Agents may sign in here without asking",
  "Guard asks before the first use",
  "You allowed agents to use it here",
]);

assert.equal(suggestedName("https://www.Shop.example.test/login"), "shop");
assert.equal(suggestedName("  portal.example.test:8443 "), "portal");
assert.equal(suggestedName(""), "");

const form = renderToStaticMarkup(createElement(PasswordForm, { onSaved: () => {}, onCancel: () => {} }));
assert.match(form, /type="checkbox"[^>]*checked=""/, "the choice is already ticked");
assert.match(form, /Agents may sign in here without asking/);
assert.match(form, /type="password"/);

const render = (props: Partial<Parameters<typeof PasswordsSection>[0]>) =>
  renderToStaticMarkup(createElement(PasswordsSection, { passwords, loadError: null, onChanged: () => {}, ...props }));
const markup = render({});
assert.match(markup, /\{\{guard:shop\}\}/);
assert.equal(markup.match(/aria-label="Remove /g)?.length, 3);
assert.match(render({ passwords: [] }), /Save a password/);
assert.equal(render({ passwords: null }), "", "a Core without the route shows nothing");
const failed = render({ passwords: null, loadError: "browser_secrets_unreadable" });
assert.match(failed, /role="alert"/);
assert.match(failed, /Retry/);
