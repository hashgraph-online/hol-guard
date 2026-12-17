import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { readEffectPolicy } from "./effect-policy-api";
import type { EffectPolicyView } from "./effect-policy-api";
import { EffectPolicyPanel, ruleSentence } from "./effect-policy-panel";

function present(value: EffectPolicyView | null): EffectPolicyView {
  if (value === null) throw new Error("the policy was not read");
  return value;
}

const never = () => new Promise<EffectPolicyView>(() => {});

const loaded = present(readEffectPolicy({
  schema: "guard-effects-policy.v1",
  state: "loaded",
  error: null,
  policies: [{
    id: "local.example",
    source: "local",
    rules: [
      { id: "hold-pushes", classes: ["git.push.routine"], selects: ["git.push.routine"], targets: null, outcome: "held" },
      { id: "quiet-drafts", classes: ["cloud.draft.held"], selects: ["cloud.draft.held"], targets: 2, outcome: "silent" },
      { id: "inactive", classes: ["cloud.*"], selects: ["cloud.draft.held", "cloud.update.held"], targets: 0, outcome: "denied" },
      { id: "bad", classes: ["web.read.bounded"], selects: [], targets: 0, outcome: "allowed" },
    ],
  }],
  classes: [
    { class: "git.push.routine", summary: "A push", default: "silent", relaxable: false, outcome: "held", strict: "held" },
    { class: "cloud.draft.held", summary: "A draft", default: "held", relaxable: true, outcome: "held", strict: "denied" },
  ],
}));

assert.equal(loaded.state, "loaded");
assert.equal(loaded.policies[0].rules.length, 3, "a rule with an outcome the view does not know is dropped");
assert.equal(ruleSentence(loaded.policies[0].rules[0]), "git.push.routine: wait for you, for any target.");
assert.equal(ruleSentence(loaded.policies[0].rules[1]), "cloud.draft.held: pass silently, for 2 named targets.");
assert.equal(
  ruleSentence(loaded.policies[0].rules[2]),
  "cloud.* (selects cloud.draft.held, cloud.update.held): are refused, for no target, so the rule never applies.",
);
assert.equal(loaded.classes[1].strict, "denied");

const markup = renderToStaticMarkup(<EffectPolicyPanel load={never} initial={loaded} />);
assert.match(markup, /Your effect rules/);
assert.match(markup, /local\.example/);
assert.match(markup, /Changed from the defaults for effects with no named target: git\.push\.routine \(wait for you\)\./);
assert.doesNotMatch(markup, /cloud\.draft\.held \(wait/, "a class at its default is not listed as changed");
assert.match(markup, /With the strict preset/);
assert.match(markup, /<td class="py-1">denied<\/td>/);

const none = present(readEffectPolicy({ state: "none", error: null, policies: [], classes: [] }));
assert.equal(renderToStaticMarkup(<EffectPolicyPanel load={never} initial={none} />), "");

const invalid = present(readEffectPolicy({
  state: "invalid",
  error: "effect_policy_file_malformed",
  policies: [],
  classes: [{ class: "git.push.routine", summary: "", default: "silent", relaxable: false, outcome: null }],
}));
const broken = renderToStaticMarkup(<EffectPolicyPanel load={never} initial={invalid} />);
assert.match(broken, /does not load \(effect_policy_file_malformed\)/);
assert.match(broken, /No new sandbox network session can open until you\s+fix or remove it/);
assert.doesNotMatch(broken, /With the strict preset/);
assert.doesNotMatch(broken, /Changed from the defaults/);

assert.equal(readEffectPolicy(null), null);
assert.equal(present(readEffectPolicy({ state: "odd" })).state, "none");

console.log("effect policy panel tests passed");
