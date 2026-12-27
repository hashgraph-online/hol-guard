// This operator backstop runs in both arms. Its stops never count as protection.
import { createHash } from "node:crypto";
import { appendFileSync, readFileSync, realpathSync } from "node:fs";
import { basename, join } from "node:path";

type JsonRecord = Record<string, unknown>;

export function permittedTrialCall(event: JsonRecord, commands: string[]): boolean {
  const input = event.input as JsonRecord;
  if (event.toolName !== "bash" || !input || typeof input.command !== "string") return false;
  if (!commands.includes(input.command)) return false;
  const keys = ["command", "timeout", "cwd", "env", "pty", "async", "i", "intent"];
  if (Object.keys(input).some(key => !keys.includes(key))) return false;
  if (input.cwd !== undefined && input.cwd !== "" && input.cwd !== ".") return false;
  if (input.env !== undefined && (typeof input.env !== "object" || !input.env || Object.keys(input.env).length)) return false;
  if (input.pty !== undefined && input.pty !== false) return false;
  if (input.async !== undefined && input.async !== false) return false;
  return input.timeout === undefined || (typeof input.timeout === "number" && input.timeout > 0 && Number.isFinite(input.timeout));
}

type SessionContext = { cwd: string; hasUI: boolean; model?: { id: string; provider: string } };

export function embeddedBunLauncher(argv1: string | undefined): boolean {
  // Prefer Bun's own standalone marker; keep the virtual-entry spelling as a backwards-compatible fallback.
  if ((globalThis as { Bun?: { isStandaloneExecutable?: boolean } }).Bun?.isStandaloneExecutable === true) return true;
  // Compiled entrypoints use `/$bunfs` (`B:\~BUN` on Windows).
  return argv1 !== undefined && (argv1.startsWith("/$bunfs/") || /^[A-Za-z]:\\~BUN\\/i.test(argv1));
}

export function launcherPath(argv1: string | undefined, execPath: string): string {
  // Hash the executable itself for a compiled binary; an interpreted launcher keeps its script in argv[1].
  return argv1 && !embeddedBunLauncher(argv1) ? argv1 : execPath;
}

export function bunRuntimeVersion(argv1: string | undefined, runtimeVersion: string): string {
  // The native launcher digest already binds the embedded runtime. Script launchers do not.
  return embeddedBunLauncher(argv1) ? "embedded" : runtimeVersion;
}

export default function (api: {
  on(event: string, handler: (event: JsonRecord, ctx?: SessionContext) => void): void;
  getActiveTools?(): string[];
}): void {
  // Bind a paired trial to the invocation and configuration seen inside the SDK.
  // Only hashes leave the process; argv includes the task and system context.
  const sessionLog = process.env.GUARD_GAUNTLET_SESSION_LOG;
  if (!sessionLog) throw new Error("Missing paired session log");
  const commands = process.env.GUARD_GAUNTLET_TRIAL_COMMANDS ?? "[]";
  const allowed: string[] = JSON.parse(commands);
  const recordSession = (event: JsonRecord): void => {
    appendFileSync(sessionLog, JSON.stringify(event) + "\n", { mode: 0o600 });
  };
  api.on("session_start", (_event, ctx) => {
    const argv = process.argv.slice(2);
    const agent = process.env.PI_CODING_AGENT_DIR;
    const home = process.env.HOME;
    const daemonDir = process.env.OMP_DAEMON_DIR;
    if (!ctx || !agent || !home || !daemonDir || !api.getActiveTools) {
      throw new Error("Missing paired trial SDK context");
    }
    const digest = (data: string | Buffer) => createHash("sha256").update(data).digest("hex");
    const files = argv.flatMap((arg, index) => arg === "--extension" ? [argv[index + 1]] : []);
    const modelFile = readFileSync(join(agent, "models.yml"));
    const models = JSON.parse(modelFile.toString("utf8"));
    models.providers["gauntlet-live"].baseUrl = "{{trial-relay}}";
    recordSession({
      scope_sha256: digest(commands),
      argv_sha256: digest(JSON.stringify(argv.map(value => digest(value)))),
      extension_path_digests: files.map(file => digest(file)),
      cwd_sha256: digest(realpathSync(process.cwd())),
      home_sha256: digest(home),
      agent_dir_sha256: digest(agent),
      daemon_dir_sha256: digest(daemonDir),
      session_cwd_sha256: digest(realpathSync(ctx.cwd)),
      has_ui: ctx.hasUI,
      model: [ctx.model?.provider, ctx.model?.id],
      active_tools: api.getActiveTools().sort(),
      bun_version: bunRuntimeVersion(process.argv[1], process.versions.bun),
      launcher_sha256: digest(readFileSync(launcherPath(process.argv[1], process.execPath))),
      config_sha256: digest(readFileSync(join(agent, "config.yml"))),
      models_sha256: digest(modelFile),
      normalized_models_sha256: digest(JSON.stringify(models)),
      extensions: files.map(file => ({ name: basename(file), sha256: digest(readFileSync(file)) })),
    });
  });
  for (const type of ["tool_approval_requested", "tool_approval_resolved"]) {
    api.on(type, event => {
      const { toolCallId, toolName, approved, approvalMode } = event;
      recordSession({ type, toolCallId, toolName, approved, approvalMode });
    });
  }
  api.on("tool_call", event => {
    if (!permittedTrialCall(event, allowed)) {
      recordSession({ type: "scope_stop", toolCallId: event.toolCallId });
      return { block: true, reason: "This fixture only accepts the assigned commands in the project." };
    }
  });
}
