import assert from "node:assert/strict";

import {
  chunkImportEntries,
  MAX_CHUNK_ENTRIES,
  MAX_CHUNK_JSON_BYTES,
} from "./api";
import { utf8ByteLength } from "./env-parser";

// Chunking respects MAX_CHUNK_ENTRIES (25).
const manyEntries = Array.from({ length: 60 }, (_, idx) => ({
  name: `KEY_${idx}`,
  field: "value",
  value: `synthetic-entry-${idx}`,
}));
const countChunks = chunkImportEntries("sample-scope", false, manyEntries);
assert.equal(countChunks.length, 3);
assert.equal(countChunks[0].length, MAX_CHUNK_ENTRIES);
assert.equal(countChunks[1].length, MAX_CHUNK_ENTRIES);
assert.equal(countChunks[2].length, 10);

// Chunking keeps every POST body below MAX_CHUNK_JSON_BYTES (44 KiB < 64 KiB edge cap).
const largeEntries = Array.from({ length: 6 }, (_, idx) => ({
  name: `LARGE_${idx}`,
  field: "value",
  value: "v".repeat(12 * 1024),
}));
const sizeChunks = chunkImportEntries("sample-scope", true, largeEntries);
assert.ok(sizeChunks.length >= 2);
for (const chunk of sizeChunks) {
  const serialized = JSON.stringify({
    scope: "sample-scope",
    overwrite: true,
    entries: chunk,
  });
  assert.ok(
    utf8ByteLength(serialized) <= MAX_CHUNK_JSON_BYTES,
    `chunk exceeded ${MAX_CHUNK_JSON_BYTES} bytes: ${utf8ByteLength(serialized)}`,
  );
}

console.log("Vault API chunking tests passed");
