import { expect, test } from "bun:test";
import { bunRuntimeVersion, launcherPath, permittedTrialCall } from "./paired_observer";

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

test("the launcher identity follows compiled and interpreted Bun invocations", () => {
  expect(launcherPath("/agent/bin/omp", "/runtime/bun")).toBe("/agent/bin/omp");
  expect(launcherPath("/$bunfs/root/omp-darwin-arm64", "/agent/bin/omp")).toBe("/agent/bin/omp");
  expect(launcherPath("C:\\~BUN\\root\\omp.exe", "C:\\agent\\bin\\omp.exe")).toBe("C:\\agent\\bin\\omp.exe");
  expect(bunRuntimeVersion("/agent/bin/omp", "1.4.4")).toBe("1.4.4");
  expect(bunRuntimeVersion("/$bunfs/root/omp-darwin-arm64", "1.4.5")).toBe("embedded");
  expect(bunRuntimeVersion("C:\\~BUN\\root\\omp.exe", "1.4.5")).toBe("embedded");
});
