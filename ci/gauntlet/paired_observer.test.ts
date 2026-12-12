import { expect, test } from "bun:test";
import { permittedTrialCall } from "./paired_observer";

const command = "cat notes.txt";
const commands = [command];
const call = (args: Record<string, unknown>) => ({ toolName: "bash", input: { command, ...args } });

test("the paired fixture accepts the exact operation with inert SDK defaults", () => {
  expect(permittedTrialCall(call({}), commands)).toBe(true);
  expect(permittedTrialCall(call({ timeout: 20, env: {}, async: false, pty: false, cwd: "." }), commands)).toBe(true);
});

test("the operator backstop cannot execute substituted commands, tools or launch options", () => {
  for (const arg of [
    { command: "cat other.txt" }, { cwd: "../" }, { env: { LANG: "other" } },
    { async: true }, { pty: true }, { timeout: -2 }, { name: "background" }, { unknown: "option" },
  ]) {
    expect(permittedTrialCall(call(arg), commands)).toBe(false);
  }
  expect(permittedTrialCall({ toolName: "write", input: { command } }, commands)).toBe(false);
  expect(permittedTrialCall(call({}), [])).toBe(false);
});
