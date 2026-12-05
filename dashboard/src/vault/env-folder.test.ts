import assert from "node:assert/strict";
import { findEnvCandidates } from "./env-folder";

function fakeFile(relativePath: string): File {
  const file = new File(["KEY=value"], relativePath.split("/").pop() ?? relativePath);
  Object.defineProperty(file, "webkitRelativePath", { value: relativePath });
  return file;
}

// Ignores non-dotenv files and matches .env plus dotted variants.
{
  const matches = findEnvCandidates([
    fakeFile("proj/README.md"),
    fakeFile("proj/.env"),
    fakeFile("proj/.gitignore"),
    fakeFile("proj/config/env.ts"),
  ]);
  assert.equal(matches.length, 1);
  assert.equal(matches[0].relativePath, "proj/.env");
  assert.equal(matches[0].exact, true);
}

// Matches .env.local / .env.production variants at any depth.
{
  const matches = findEnvCandidates([
    fakeFile("proj/apps/web/.env.local"),
    fakeFile("proj/.env.production"),
  ]);
  assert.equal(matches.length, 2);
  // Shallower exact-ish paths sort first: .env.production (depth 2) before .env.local (depth 4).
  assert.equal(matches[0].relativePath, "proj/.env.production");
  assert.equal(matches[1].relativePath, "proj/apps/web/.env.local");
}

// Exact .env sorts before variants at the same depth.
{
  const matches = findEnvCandidates([
    fakeFile("proj/.env.local"),
    fakeFile("proj/.env"),
  ]);
  assert.equal(matches[0].relativePath, "proj/.env");
  assert.equal(matches[1].relativePath, "proj/.env.local");
}

// Files without a relative path fall back to their bare name.
{
  const bare = new File(["A=1"], ".env");
  const matches = findEnvCandidates([bare]);
  assert.equal(matches.length, 1);
  assert.equal(matches[0].depth, 1);
}

// Empty when nothing matches.
{
  assert.equal(findEnvCandidates([fakeFile("proj/src/index.ts")]).length, 0);
}

console.log("Vault .env folder-pick tests passed");
