import assert from "node:assert/strict";

import {
  buildReferenceTemplate,
  parseDotEnvContent,
} from "./env-parser";

const sampleA = ["sample", "secret", "alpha"].join("-");
const sampleB = ["sample", "secret", "beta"].join("-");
const sampleC = ["sample", "secret", "gamma"].join("-");

const rawEnv = [
  "# Project configuration",
  `export API_TOKEN="${sampleA}"`,
  `DB_URL='${sampleB}'`,
  `PLAIN_KEY=${sampleC} # trailing inline comment`,
  "EMPTY_KEY=",
  "BAD KEY=ignored",
  "latest=not-allowed",
  'MULTILINE_KEY="line1\\nline2"',
  `API_TOKEN="replacement-${sampleA}"`,
].join("\n");

const { summary, values } = parseDotEnvContent(".env.local", rawEnv);

assert.equal(summary.fileName, ".env.local");
assert.equal(summary.validCount, 3);
assert.equal(summary.duplicateCount, 1);
assert.equal(summary.skippedCount, 1);
assert.equal(summary.errorCount, 3);

// Security invariant: summary MUST NEVER contain any secret bytes.
const serializedSummary = JSON.stringify(summary);
assert.doesNotMatch(serializedSummary, new RegExp(sampleA));
assert.doesNotMatch(serializedSummary, new RegExp(sampleB));
assert.doesNotMatch(serializedSummary, new RegExp(sampleC));

// Latest duplicate wins and earlier duplicate value is removed from the ephemeral map.
const validRows = summary.rows.filter((row) => row.status === "valid");
assert.deepEqual(
  validRows.map((row) => row.normalizedName),
  ["DB_URL", "PLAIN_KEY", "API_TOKEN"],
);
assert.equal(values.size, 3);
assert.equal(values.get(validRows[0].id), sampleB);
assert.equal(values.get(validRows[1].id), sampleC);
assert.equal(values.get(validRows[2].id), `replacement-${sampleA}`);

// Control chars / escaped newlines are flagged rather than failing silently later.
const multilineRow = summary.rows.find((row) => row.rawKey === "MULTILINE_KEY");
assert.equal(multilineRow?.status, "control_chars");
assert.equal(values.has(multilineRow!.id), false);

// Template contains only guard-secret:// references, never values.
const template = buildReferenceTemplate("demo-app", [
  { name: "API_TOKEN" },
  { name: "DB_URL" },
]);
assert.match(template, /API_TOKEN=guard-secret:\/\/native\/demo-app\/API_TOKEN#value/);
assert.match(template, /DB_URL=guard-secret:\/\/native\/demo-app\/DB_URL#value/);
assert.doesNotMatch(template, new RegExp(sampleA));
assert.doesNotMatch(template, new RegExp(sampleB));

// Oversized files fail cleanly.
assert.throws(
  () => parseDotEnvContent("huge.env", "A=".padEnd(600 * 1024, "x")),
  /import limit/i,
);

console.log("Vault .env parser tests passed");
