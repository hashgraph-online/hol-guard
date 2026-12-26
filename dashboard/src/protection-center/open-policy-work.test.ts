import assert from "node:assert/strict";

import { samePolicyBase } from "./open-policy-work";

const base = {
  catalog: { catalog_digest: "a" },
  effective: { revision: 1, catalog_digest: "a", health: "protected" as const, global_lockdown: false },
};

assert.equal(samePolicyBase(base, structuredClone(base)), true);
assert.equal(samePolicyBase(base, { ...base, catalog: { catalog_digest: "b" } }), false);
for (const change of [
  { revision: 2 },
  { catalog_digest: "b" },
  { health: "degraded-acknowledged" as const },
  { global_lockdown: true },
]) {
  assert.equal(samePolicyBase(base, { ...base, effective: { ...base.effective, ...change } }), false);
}
