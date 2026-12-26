import assert from "node:assert/strict";

import type { ExtensionControlLayer } from "../extension-controls-api";
import { samePolicyBase } from "./open-policy-work";

const managed: ExtensionControlLayer = {
  schema_version: "1.0.0", kind: "signed-cloud", catalog_digest: "a", global_lockdown: false, controls: [],
};
const base = {
  catalog: { catalog_digest: "a" },
  effective: { revision: 1, catalog_digest: "a", health: "protected" as const, global_lockdown: false, layers: [] as ExtensionControlLayer[] },
};

assert.equal(samePolicyBase(base, structuredClone(base)), true);
assert.equal(samePolicyBase(base, { ...base, catalog: { catalog_digest: "b" } }), false);
for (const change of [
  { revision: 2 },
  { catalog_digest: "b" },
  { health: "degraded-acknowledged" as const },
  { global_lockdown: true },
  { layers: [managed] },
]) {
  assert.equal(samePolicyBase(base, { ...base, effective: { ...base.effective, ...change } }), false);
}
