//! Pre-tool screens for the commands that run a project's tests and
//! formatters: pytest, `unittest`, test-named Python, Node, Bun and tsx
//! scripts, Prettier checks and the package-manager scripts that wrap them.
//! Each screen decides whether the command stays inside an already-admitted
//! containment boundary, so the file is runtime policy, not a test module.

#[cfg(test)]
#[path = "restricted_test_commands_entry_tests.rs"]
mod entry_tests;
#[cfg(test)]
#[path = "restricted_test_commands_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "restricted_test_commands_tsx_tests.rs"]
mod tsx_tests;
#[cfg(test)]
#[path = "restricted_test_commands_unbuffered_tests.rs"]
mod unbuffered_tests;

use crate::contained_argv::{
    ava_contained_call, borp_contained_call, contained_runner_call, cucumber_contained_call,
    jasmine_contained_call, jest_contained_call, lab_contained_call, mocha_contained_call,
    npm_exec_inert_option, poku_contained_call, qunit_contained_call, tap_contained_call,
    tape_contained_call, tsd_contained_call, uvu_contained_call,
};
use crate::contained_node_tool::{entry_tool, supported_tool_in, writes_or_chains, ToolMode};
use crate::CanonicalCommandV1;
use std::path::Path;

#[path = "bun_eval_screen.rs"]
mod bun_eval_screen;
#[path = "package_script_route.rs"]
pub(super) mod package_script;

/// Bun evaluation shares the Node evaluation profile under its own reason, so
/// a receipt can admit Bun's package-protection permission without admitting
/// it for `node -e`.
const BUN_EVAL_REASON: &str = "native_bun_eval_readonly_containment_required";

fn python_runtime_name(name: &str) -> bool {
    // Windows resolves `python3` to `python.exe`, case-insensitively.
    let lowered;
    let name = if cfg!(windows) {
        lowered = name.to_ascii_lowercase();
        lowered.strip_suffix(".exe").unwrap_or(&lowered)
    } else {
        name
    };
    name.strip_prefix("python").is_some_and(|suffix| {
        suffix.is_empty()
            || suffix
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    })
}

/// Strip capability-reducing isolation flags, and `-u`, which only stops
/// Python buffering its own output; anything else ends the prefix. The sink
/// reads the same flags (`crate::contained_argv::python_runtime_args`).
fn python_after_isolation_flags(arguments: &[String]) -> Option<&[String]> {
    let mut rest = arguments;
    let mut flags = 0_u8;
    while let Some(flag) = rest.first() {
        let bits = match flag.as_str() {
            "-I" => 1,
            "-S" => 2,
            "-IS" | "-SI" => 3,
            "-u" => 4,
            _ => break,
        };
        if flags & bits != 0 {
            return None;
        }
        flags |= bits;
        rest = &rest[1..];
    }
    Some(rest)
}

fn python_inline_eval_args(arguments: &[String]) -> bool {
    python_after_isolation_flags(arguments)
        .is_some_and(|rest| matches!(rest, [flag, _program] if flag == "-c"))
}

/// `python3 test_calc.py`: a test-named workspace script. Run read-only it is
/// no more capable than inline evaluation of the same file, so it shares that
/// boundary. Other scripts usually write, so they stay reviewed.
fn python_test_script_args(arguments: &[String]) -> bool {
    python_after_isolation_flags(arguments).is_some_and(|rest| {
        matches!(rest, [script, ..] if workspace_relative(script) && test_script_name(script))
    })
}

/// `python3 -m unittest`: imports workspace test modules, which read-only is
/// no more capable than inline evaluation, so it shares that boundary.
fn python_unittest_args(arguments: &[String]) -> bool {
    python_after_isolation_flags(arguments).is_some_and(|rest| {
        matches!(rest, [flag, module, ..] if flag == "-m" && module == "unittest")
            && rest[2..]
                .iter()
                .all(|argument| !argument.contains(['<', '>', '|', '&', ';', '`', '$']))
    })
}

pub(super) fn test_script_name(script: &str) -> bool {
    let name = script.rsplit('/').next().unwrap_or(script);
    let Some(stem) = name.strip_suffix(".py") else {
        return false;
    };
    stem.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        && (stem.starts_with("test_")
            || stem.ends_with("_test")
            || matches!(stem, "test" | "tests" | "runtests" | "run_tests"))
}

/// Type stripping and warning filters change how Node loads and reports a
/// script, not what the script can reach.
fn node_after_script_flags(arguments: &[String]) -> &[String] {
    let mut rest = arguments;
    while let [flag, tail @ ..] = rest {
        let neutral = matches!(
            flag.as_str(),
            "--experimental-strip-types" | "--experimental-transform-types" | "--no-warnings"
        ) || flag.strip_prefix("--disable-warning=").is_some_and(|code| {
            !code.is_empty()
                && code.len() <= 64
                && code
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        });
        if !neutral {
            break;
        }
        rest = tail;
    }
    rest
}

/// `node --experimental-strip-types math.test.ts`: a test-named workspace
/// script shares the inline evaluation boundary, as Python test scripts do.
fn node_test_script_args(arguments: &[String]) -> bool {
    matches!(node_after_script_flags(arguments), [script, ..]
        if crate::contained_argv::workspace_test_script(script))
}

/// `tsx math.test.ts` in its installed forms, with or without the Node
/// test-runner flags Node reads ahead of the script. The sink loads the file
/// through the package's own loader inside the Vitest transform boundary.
fn tsx_test_script_args(name: &str, arguments: &[String]) -> bool {
    let rest = match (name, arguments) {
        ("tsx", rest) => rest,
        ("npx", [flag, tool, rest @ ..]) if flag == "--no-install" && tool == "tsx" => rest,
        ("npx", [tool, rest @ ..]) if tool == "tsx" => rest,
        ("node" | "nodejs", [entry, rest @ ..])
            if entry
                .replace('\\', "/")
                .ends_with("/node_modules/tsx/dist/cli.mjs") =>
        {
            rest
        }
        // The sink's own launch form, which the hook authorizes again before
        // running it. Typed directly, the sink does not prepare it.
        ("node" | "nodejs", [flag, loader, rest @ ..])
            if flag == "--import"
                && loader
                    .replace('\\', "/")
                    .ends_with("/node_modules/tsx/dist/loader.mjs") =>
        {
            rest
        }
        _ => return false,
    };
    let (flags, rest) = rest.split_at(crate::contained_argv::tsx_runner_flag_count(rest));
    let named = |script: &String| crate::contained_argv::workspace_test_script(script);
    if crate::contained_argv::tsx_runner_test_mode(flags) {
        // Node runs each remaining word as a test file of its own, walks a
        // directory for the files inside it, or discovers them itself when the
        // run names none. A word that leaves the workspace is code the run
        // loads rather than inert argv, so the path still has to stay inside
        // it -- but which leaf names count as tests is Node's own business,
        // and `node --test` already takes the same paths without asking.
        return rest
            .iter()
            .all(|value| crate::contained_argv::workspace_script_path(value));
    }
    matches!(rest, [script, ..] if named(script))
}

/// Classify a direct pytest invocation for delegation, never direct allowance.
/// The execution sink must resolve the interpreter and enforce pytest-readonly-v2.
pub(super) fn requires_pytest_containment(model: &CanonicalCommandV1) -> bool {
    if model.confidence != "exact"
        || model.path_overridden
        || !model.wrapper_chain.is_empty()
        || model.segments.len() != 1
    {
        return false;
    }
    let segment = &model.segments[0];
    if !segment.environment_names.is_empty() || segment.pipeline_index != 0 {
        return false;
    }
    let Some(executable) = segment.executable.as_deref() else {
        return false;
    };
    let name = super::executable_basename(executable);
    if matches!(name, "pytest" | "py.test") {
        return true;
    }
    python_interpreter_name(name)
        && crate::pytest_argv::python_args_target_pytest(&segment.arguments)
}

/// Whether `name` is an installed Python interpreter's own name.
///
/// A host that holds several Pythons is told which one to run by naming its
/// version, so `python3.12 -m pytest` is the same read-only run as
/// `python3 -m pytest` and the delegation reads both. The sink resolves the
/// interpreter and applies pytest-readonly-v2 either way; this reading only
/// decides whether the run is handed to it rather than reviewed.
///
/// The `pythonw` and `.exe` spellings the sink also answers to are left out:
/// the contained route has no Windows backend, so reporting containment there
/// would replace a review with a capability that cannot run the command.
fn python_interpreter_name(name: &str) -> bool {
    let Some(version) = name.strip_prefix("python") else {
        return false;
    };
    version.is_empty()
        || version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

fn executable_is_bunx(executable: &str) -> bool {
    super::executable_basename(executable) == "bunx"
}

/// A lexical subdirectory; the sink resolves it and rejects escapes. The
/// sink reads the same answer, so the two cannot drift apart.
fn workspace_relative(directory: &str) -> bool {
    crate::contained_node_tool::workspace_relative(directory)
}

fn bun_eval_flag(flag: &str) -> bool {
    matches!(flag, "-e" | "--eval" | "-p" | "--print")
}

/// Whether `reason` may carry the Node package-protection permission. Bun is a
/// package manager image, so its inline evaluation always reports it; the
/// evaluation still runs in the Node read-only boundary.
pub(super) fn package_permission_contained(
    reason: Option<&str>,
    model: Option<&CanonicalCommandV1>,
) -> bool {
    match reason {
        Some(
            "native_vitest_readonly_containment_required"
            | "native_package_test_readonly_containment_required"
            | "native_node_test_readonly_containment_required"
            | "native_node_tool_readonly_containment_required"
            | "native_node_build_output_containment_required",
        ) => true,
        Some(BUN_EVAL_REASON) => model.is_some_and(bun_inline_eval),
        _ => false,
    }
}

/// `bun -e <program>` whose program passes the read-only screen. Anything
/// else keeps Bun's package-protection review.
fn bun_eval_args(arguments: &[String]) -> bool {
    matches!(arguments, [flag, program]
        if bun_eval_flag(flag) && bun_eval_screen::reads_only(program))
}

/// The whole command is `bun -e|--eval|-p|--print <program>` with a screened
/// program: an evaluation with no package operation, environment assignment
/// or wrapper.
pub(super) fn bun_inline_eval(model: &CanonicalCommandV1) -> bool {
    model.confidence == "exact"
        && !model.path_overridden
        && model.wrapper_chain.is_empty()
        && matches!(model.segments.as_slice(), [segment]
            if segment.environment_names.is_empty()
                && segment.wrapper_chain.is_empty()
                && !segment.path_overridden
                && segment.executable.as_deref().map(super::executable_basename) == Some("bun")
                && bun_eval_args(&segment.arguments))
}

/// `python report.py` or `node report.mjs` on Windows: an ordinary workspace
/// script whose source only reads (`script_content::read_only`). Windows has
/// no workspace sandbox to run it in, so it shares the inline evaluation
/// boundary there; a script that writes, launches or imports a package keeps
/// its review. The sink accepts the same names (`contained_argv`).
pub(super) fn windows_script_reason(
    model: &CanonicalCommandV1,
    context: super::PathContext<'_>,
) -> Option<&'static str> {
    use super::script_content::Language;
    if model.confidence != "exact"
        || model.path_overridden
        || !model.wrapper_chain.is_empty()
        || model.segments.len() != 1
    {
        return None;
    }
    let segment = &model.segments[0];
    if !segment.environment_names.is_empty() || segment.pipeline_index != 0 {
        return None;
    }
    let name = crate::program_basename(segment.executable.as_deref()?).to_ascii_lowercase();
    let arguments = segment.arguments.as_slice();
    let (language, script, reason) = if python_runtime_name(&name) {
        let [script, ..] = python_after_isolation_flags(arguments)? else {
            return None;
        };
        (
            Language::Python,
            script,
            "native_python_eval_readonly_containment_required",
        )
    } else if matches!(name.as_str(), "node" | "nodejs") {
        let [script, ..] = node_after_script_flags(arguments) else {
            return None;
        };
        (
            Language::Node,
            script,
            "native_node_eval_readonly_containment_required",
        )
    } else {
        return None;
    };
    let file = script.rsplit('/').next().unwrap_or(script);
    let (stem, extension) = file.rsplit_once('.')?;
    let named = !stem.is_empty()
        && !stem.starts_with('.')
        && stem
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        && match language {
            Language::Python => extension == "py",
            Language::Node => matches!(extension, "js" | "mjs" | "cjs"),
        };
    if !named || !workspace_relative(script) {
        return None;
    }
    let workspace = std::fs::canonicalize(context.cwd?).ok()?;
    let path = std::fs::canonicalize(workspace.join(script)).ok()?;
    (path.starts_with(&workspace)
        && path.is_file()
        && super::script_content::read_only::read_only(language, &path))
    .then_some(reason)
}

/// The script a package-manager command names. npm and Bun need the explicit
/// `run`; pnpm and Yarn also run a script named directly, and a project that
/// documents `pnpm lint` or `yarn build` is spelling the same work. The sink
/// resolves the script body either way, so both spellings reach it together.
/// Subcommands pnpm and Yarn classic run themselves.
///
/// Both managers only fall back to a manifest script when the bare word is not
/// one of their own, so a project that happens to define a `check` or `exec`
/// script does not change what `yarn check` or `pnpm exec` runs. `test` and
/// `start` stay out of this list: those two are the script of that name.
const MANAGER_SUBCOMMANDS: &[&str] = &[
    "add",
    "audit",
    "autoclean",
    "bin",
    "cache",
    "check",
    "config",
    "create",
    "dedupe",
    "deploy",
    "dlx",
    "doctor",
    "env",
    "exec",
    "fetch",
    "generate-lock-entry",
    "global",
    "help",
    "i",
    "import",
    "info",
    "init",
    "install",
    "licenses",
    "link",
    "list",
    "login",
    "logout",
    "ls",
    "node",
    "outdated",
    "owner",
    "pack",
    "patch",
    "pkg",
    "policies",
    "prune",
    "publish",
    "rebuild",
    "remove",
    "rm",
    "root",
    "run",
    "server",
    "setup",
    "store",
    "tag",
    "team",
    "unlink",
    "unplug",
    "up",
    "update",
    "upgrade",
    "upgrade-interactive",
    "version",
    "versions",
    "why",
    "whoami",
    "workspace",
    "workspaces",
];

/// The arguments left after a package manager's spelling of a local-bin run:
/// the workspace's own installed binary, the work `npx` names. `npm x` is
/// npm's documented alias for `npm exec`, and npm documents a `--` before the
/// tool, so the separator belongs to the spelling. `bun exec` runs a shell
/// string rather than a binary, so it is not one of these, and a manager
/// option before the subcommand (`pnpm -r`, `--filter`) fans the run out past
/// one package and keeps the review. An option that only chooses how much the
/// manager prints names no package, so it is peeled before the subcommand is
/// read and `npm --silent exec tsc` or `pnpm --silent exec tsc` stays the
/// local-bin run it is.
pub(crate) fn manager_local_bin_arguments<'a>(
    manager: &str,
    arguments: &'a [String],
) -> Option<&'a [String]> {
    let arguments = crate::contained_argv::manager_reporting_options_peeled(manager, arguments);
    let mut rest = match (manager, arguments) {
        ("npm", [subcommand, rest @ ..]) if subcommand == "exec" || subcommand == "x" => rest,
        ("pnpm" | "yarn", [subcommand, rest @ ..]) if subcommand == "exec" => rest,
        _ => return None,
    };
    // `npx` is npm's own name for `npm exec`, and the two take the same
    // options before the tool: they answer the install prompt, choose between
    // the cache and the registry, or set how much the runner prints. None of
    // them names a package, so the tool behind them is still the workspace's
    // own one and the run is the same local-bin run either spelling makes.
    // `pnpm exec` and `yarn exec` keep reading only the separator past the
    // reporting options already peeled above, because their remaining options
    // (`--recursive`, `--filter`, `--parallel`) choose which packages the run
    // reaches.
    if manager == "npm" {
        while let [option, tail @ ..] = rest {
            if !npm_exec_inert_option(option) {
                break;
            }
            rest = tail;
        }
    }
    let rest = match rest {
        [separator, rest @ ..] if separator == "--" => rest,
        rest => rest,
    };
    // The sinks run the project's own tool. A manager option before the tool
    // is not a local-bin run.
    rest.first().filter(|tool| !tool.starts_with('-'))?;
    Some(rest)
}

/// The script a manager run names, with the words the run passes on to it.
///
/// `npm run lint -- --fix` hands `--fix` to the script's own command, so the
/// tail belongs to the run the manifest body spells and is gated with it. A
/// tail that is not introduced by `--` is not a package script run.
///
/// An option that only chooses how much the manager prints names no script,
/// so the reading looks behind it, both before the `run` verb and after it:
/// `npm --silent run lint` and `npm run --silent lint` are the same run as
/// `npm run lint`. The peeled options are the manager's own reporting
/// options; an option that moves the directory or fans the run out is not
/// among them, so a peeled reading never names a different script.
pub(crate) fn manager_script_task<'a>(
    manager: &str,
    arguments: &'a [String],
) -> Option<(&'a str, &'a [String])> {
    let arguments = crate::contained_argv::manager_reporting_options_peeled(manager, arguments);
    if let [run, tail @ ..] = arguments {
        if crate::contained_argv::names_script_run_verb(manager, run) {
            let tail = crate::contained_argv::manager_reporting_options_peeled(manager, tail);
            return match tail {
                [task] => Some((task.as_str(), &tail[1..])),
                [task, separator, rest @ ..] if separator == "--" => Some((task.as_str(), rest)),
                _ => None,
            };
        }
    }
    let bare = matches!(manager, "pnpm" | "yarn");
    match arguments {
        [task] if bare && !MANAGER_SUBCOMMANDS.contains(&task.as_str()) => {
            Some((task.as_str(), &arguments[1..]))
        }
        [task, separator, tail @ ..]
            if bare && separator == "--" && !MANAGER_SUBCOMMANDS.contains(&task.as_str()) =>
        {
            Some((task.as_str(), tail))
        }
        _ => None,
    }
}

/// The workspace's own installed test runner, launched by its entry path and
/// taking one contained pass.
///
/// Node and Bun both execute a JavaScript entry, and the sink relaunches the
/// resolved entry under Node whichever runtime the call named, so the two
/// spellings of one run are admitted together. The entry alone is not the
/// answer: the tail still has to read as a single contained pass.
fn local_runner_entry_call(arguments: &[String]) -> bool {
    matches!(arguments, [entry, rest @ ..] if crate::contained_argv::local_vitest_entry(&entry.replace('\\', "/")) && crate::contained_argv::vitest_runs_once(rest))
        || matches!(arguments, [entry, rest @ ..] if crate::contained_argv::local_jest_entry(&entry.replace('\\', "/")) && jest_contained_call(rest))
        || matches!(arguments, [entry, rest @ ..] if crate::contained_argv::local_mocha_entry(&entry.replace('\\', "/")) && mocha_contained_call(rest))
        || matches!(arguments, [entry, rest @ ..] if crate::contained_argv::local_ava_entry(&entry.replace('\\', "/")) && ava_contained_call(rest))
        || matches!(arguments, [entry, rest @ ..] if crate::contained_argv::local_jasmine_entry(&entry.replace('\\', "/")) && jasmine_contained_call(rest))
        || matches!(arguments, [entry, rest @ ..] if crate::contained_argv::local_qunit_entry(&entry.replace('\\', "/")) && qunit_contained_call(rest))
        || matches!(arguments, [entry, rest @ ..] if crate::contained_argv::local_uvu_entry(&entry.replace('\\', "/")) && uvu_contained_call(rest))
        || matches!(arguments, [entry, rest @ ..] if crate::contained_argv::local_tape_entry(&entry.replace('\\', "/")) && tape_contained_call(rest))
        || matches!(arguments, [entry, rest @ ..] if crate::contained_argv::local_tsd_entry(&entry.replace('\\', "/")) && tsd_contained_call(rest))
        || matches!(arguments, [entry, rest @ ..] if crate::contained_argv::local_tap_entry(&entry.replace('\\', "/")) && tap_contained_call(rest))
        || matches!(arguments, [entry, rest @ ..] if crate::contained_argv::local_borp_entry(&entry.replace('\\', "/")) && borp_contained_call(rest))
        || matches!(arguments, [entry, rest @ ..] if crate::contained_argv::local_poku_entry(&entry.replace('\\', "/")) && poku_contained_call(rest))
        || matches!(arguments, [entry, rest @ ..] if crate::contained_argv::local_lab_entry(&entry.replace('\\', "/")) && lab_contained_call(rest))
        || matches!(arguments, [entry, rest @ ..] if crate::contained_argv::local_cucumber_entry(&entry.replace('\\', "/")) && cucumber_contained_call(rest))
}

/// The mode the supported tool behind this command runs in, read through the
/// same table `contained_node_tool` routes with. The admission and the sink
/// that executes the run share one reading of which tools are supported and
/// which of their modes only reports, so the two cannot drift apart.
fn node_tool_mode(
    executable: &str,
    arguments: &[String],
    directory: Option<&Path>,
) -> Option<ToolMode> {
    // The runner's own options are peeled where the route peels them, so the
    // tool this reading admits is the tool the sink starts: `--no-install`
    // only refuses to fetch what is missing, and Bun's `--cwd` names the
    // directory the run stands in. That directory is where a `tsc` run reads
    // its no-emit mode from, so it is read here as well.
    let mut run_directory = directory.map(Path::to_path_buf);
    let (name, rest) = match (executable, arguments) {
        ("bunx" | "npx", []) => return None,
        ("bunx" | "npx", arguments) => {
            let (named, rest) =
                crate::contained_node_tool::runner_options_peeled(executable, arguments, directory);
            if let Some(named) = named {
                run_directory = run_directory.map(|base| base.join(named));
            }
            let (tool, rest) = rest.split_first()?;
            (tool.as_str(), rest)
        }
        // `node` names the entrypoint file the tool published, which is read
        // back to the tool's own name.
        ("node" | "nodejs", [entry, rest @ ..]) => (entry_tool(entry), rest),
        ("node" | "nodejs", []) => return None,
        _ => (executable, arguments),
    };
    supported_tool_in(name, rest, run_directory.as_deref()).map(|(_, _, mode)| mode)
}

pub(super) fn readonly_test_reason(
    model: &CanonicalCommandV1,
    directory: Option<&Path>,
) -> Option<&'static str> {
    if requires_pytest_containment(model) {
        return Some("native_pytest_readonly_containment_required");
    }
    if model.confidence != "exact"
        || model.path_overridden
        || !model.wrapper_chain.is_empty()
        || model.segments.len() != 1
    {
        return None;
    }
    let segment = &model.segments[0];
    if !segment.environment_names.is_empty() || segment.pipeline_index != 0 {
        return None;
    }
    let executable = segment.executable.as_deref()?;
    let arguments = segment.arguments.as_slice();
    if executable
        .replace('\\', "/")
        .contains("/node_modules/@esbuild/")
        && executable.ends_with("/bin/esbuild")
        && matches!(arguments, [service, ping] if ping == "--ping"
        && service.strip_prefix("--service=").is_some_and(|version| {
            let parts: Vec<_> = version.split('.').collect();
            parts.len() == 3 && parts.iter().all(|part| !part.is_empty() && part.len() <= 8
                && part.bytes().all(|byte| byte.is_ascii_digit()))
        }))
    {
        // Delegation only: the sink snapshots this local image and executes it
        // inside the same credential-filtering, read-only Vitest boundary.
        return Some("native_vitest_readonly_containment_required");
    }
    // Windows hands over the resolved image, `node.exe` for `node` and
    // `bun.exe` for `bun`; read those two by their program name.
    let program = crate::program_basename(executable);
    let runtime = matches!(program, "node" | "nodejs" | "bun");
    let arguments = if matches!(program, "node" | "nodejs") {
        match arguments {
            [flag, rest @ ..] if flag.starts_with("--max-old-space-size=") => {
                let value = flag.strip_prefix("--max-old-space-size=")?;
                if value.is_empty()
                    || !value.bytes().all(|byte| byte.is_ascii_digit())
                    || !matches!(value.parse::<u32>(), Ok(16..=131072))
                {
                    return None;
                }
                rest
            }
            rest => rest,
        }
    } else {
        arguments
    };
    match (
        if runtime {
            program
        } else {
            super::executable_basename(executable)
        },
        arguments,
    ) {
        (name, args)
            if python_runtime_name(name)
                && (python_inline_eval_args(args)
                    || python_test_script_args(args)
                    || python_unittest_args(args)) =>
        {
            return Some("native_python_eval_readonly_containment_required");
        }
        ("node" | "nodejs", [flag, _program]) if matches!(flag.as_str(), "-e" | "--eval") => {
            return Some("native_node_eval_readonly_containment_required");
        }
        // Same evaluation boundary as Node; the sink approves the Bun image.
        ("bun", args) if bun_eval_args(args) => return Some(BUN_EVAL_REASON),
        // `bun test` is Bun's own runner rather than the package `test`
        // script, so it is admitted as the direct test run it is. This sits
        // ahead of the manager-`test` arm below, which would otherwise hand
        // the command a package-test receipt no manifest can resolve.
        ("bun", [test, args @ ..])
            if test == "test" && crate::contained_argv::bun_test_runs_once(args) =>
        {
            return Some("native_node_test_readonly_containment_required");
        }
        // `bun math.test.ts` runs that one file as a script; Bun starts no
        // test runner for it. The pass is that `bun test` already loads the
        // same file, inside the same read-only profile, as one of the test
        // files it discovers, so naming it widens nothing.
        ("bun", args) if crate::contained_argv::bun_test_script_once(args) => {
            return Some("native_node_test_readonly_containment_required");
        }
        (name, args) if tsx_test_script_args(name, args) => {
            return Some("native_vitest_readonly_containment_required");
        }
        ("node" | "nodejs", args) if node_test_script_args(args) => {
            return Some("native_node_eval_readonly_containment_required");
        }
        _ => {}
    }
    if matches!(
        super::executable_basename(executable),
        "npm" | "pnpm" | "bun" | "yarn"
    ) {
        // A project splits its suites across `test:unit`, `test:e2e` and the
        // rest of the `test:` family, which are the same kind of entry as
        // `test` itself. The name only says which entry the sink reads; the
        // body behind it still has to spell a run the sink admits. A bare
        // name is a script only for the managers that run one.
        let manager = super::executable_basename(executable);
        let named = |task: &String| {
            (crate::contained_package_test::test_task(task)
                && (task.as_str() == "test" || matches!(manager, "pnpm" | "yarn")))
                || crate::contained_argv::aliased_test_script_name(manager, task).is_some()
        };
        // An option that only chooses how much the manager prints names no
        // script, so the reading looks behind it, before the `run` verb and
        // after it. The sink reads the same words, so a quiet spelling routes
        // to the run the loud one names rather than staying under review.
        let arguments = crate::contained_argv::manager_reporting_options_peeled(manager, arguments);
        let rest = match arguments {
            [test, rest @ ..] if named(test) && manager != "bun" => Some(rest),
            [run, tail @ ..] if crate::contained_argv::names_script_run_verb(manager, run) => {
                match crate::contained_argv::manager_reporting_options_peeled(manager, tail) {
                    [test, rest @ ..] if crate::contained_package_test::test_task(test) => {
                        Some(rest)
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        // npm reads its own configuration options anywhere on the line, so a
        // trailing one names no test argument. Measured against npm 11.6.2,
        // `npm test --silent`, `npm test -s` and `npm test --loglevel=error`
        // each hand the script an empty argv, while pnpm, yarn and Bun pass
        // the same word through to the script, so only npm's tail is peeled.
        let rest = rest.map(|rest| match manager {
            "npm" => crate::contained_argv::manager_reporting_options_peeled(manager, rest),
            _ => rest,
        });
        if rest.is_some_and(|rest| rest.is_empty() || rest.first().is_some_and(|arg| arg == "--")) {
            // This is only a routing receipt. The sink resolves the manifest,
            // rejects lifecycle/shell effects and checks the underlying runner.
            return Some("native_package_test_readonly_containment_required");
        }
    }
    // `bun x` is Bun's spelling of `bunx`; the later proofs read it as one.
    // Bun takes `--cwd` only before `x`, so a later one is not unwrapped.
    // `npm exec`, `npm x`, `yarn exec` and `pnpm exec` are each a manager's
    // spelling of the same local-bin run `npx` names, so they read as `npx`.
    // Windows hands over the resolved image, `node.exe` for `node`. One name
    // for the program keeps every route below reading the same command.
    let (executable, arguments) = if let Some(rest) =
        manager_local_bin_arguments(crate::program_basename(executable), arguments)
    {
        ("npx", rest)
    } else {
        match arguments {
            [wrapper, no_install, rest @ ..]
                if crate::program_basename(executable) == "bun"
                    && wrapper == "x"
                    && no_install == "--no-install"
                    && !rest.first().is_some_and(|word| word.starts_with("--cwd")) =>
            {
                ("bunx", rest)
            }
            [wrapper, rest @ ..]
                if crate::program_basename(executable) == "bun"
                    && wrapper == "x"
                    && !rest.first().is_some_and(|word| word.starts_with("--cwd")) =>
            {
                ("bunx", rest)
            }
            _ => (crate::program_basename(executable), arguments),
        }
    };
    let mode = node_tool_mode(executable, arguments, directory);
    let manager = matches!(executable, "bun" | "npm" | "pnpm" | "yarn");
    // The sink refuses a write or a chain in every mode, so a build carrying
    // one is left to ordinary review rather than sent to a route that would
    // only turn it away.
    if (mode == Some(ToolMode::Build)
        || (manager
            && manager_script_task(executable, arguments).is_some_and(|(task, _)| task == "build")))
        && !writes_or_chains(arguments)
    {
        return Some("native_node_build_output_containment_required");
    }
    // The script body is what runs, not the name a project chose for it:
    // `format:check` and `ci:lint` are the work `lint` is. The route below
    // reads the manifest and keeps this only for a body the sink runs.
    let read_only_node_tool = if manager {
        // The tail is the agent's own text, and the manifest that names the
        // tool behind the task is only read at the sink. The admission can
        // therefore ask no more than whether some supported tool could take
        // these words; the sink reads them again against the one tool the
        // body spells. A tail no tool could take is left to ordinary review
        // instead of being handed a read-only routing receipt.
        manager_script_task(executable, arguments).is_some_and(|(_, tail)| {
            crate::contained_node_tool::passed_tail_reports_only_for_some_tool(tail)
        })
    } else {
        mode == Some(ToolMode::Report)
    };
    if read_only_node_tool && !writes_or_chains(arguments) {
        return Some("native_node_tool_readonly_containment_required");
    }
    if super::executable_basename(executable) == "git"
        && super::git_helper_context::git_helper_context_required(
            model,
            super::PathContext::default(),
        )
    {
        return Some("native_git_readonly_containment_required");
    }
    let runner = match super::executable_basename(executable) {
        "bun" => {
            let wrapped = match arguments {
                [flag, directory, rest @ ..]
                    if flag == "--cwd" && !directory.is_empty() && !directory.starts_with('-') =>
                {
                    rest
                }
                [flag, rest @ ..] if flag.starts_with("--cwd=") && flag.len() > 6 => rest,
                rest => rest,
            };
            matches!(wrapped, [wrapper, rest @ ..] if wrapper == "x" && contained_runner_call(rest))
                || matches!(wrapped, [wrapper, flag, rest @ ..] if wrapper == "x" && flag == "--no-install" && contained_runner_call(rest))
                // Bun runs a JavaScript entry the way Node does, so the entry
                // launch is read off the call as given: `--cwd` names no entry
                // at that position, and the sink refuses it for the same
                // reason rather than running a file the call never spelled.
                || local_runner_entry_call(arguments)
        }
        "bunx" | "npx" => {
            let arguments = match arguments {
                [flag, directory, rest @ ..]
                    if executable_is_bunx(executable)
                        && flag == "--cwd"
                        && workspace_relative(directory) =>
                {
                    rest
                }
                [flag, rest @ ..]
                    if executable_is_bunx(executable)
                        && flag.strip_prefix("--cwd=").is_some_and(workspace_relative) =>
                {
                    rest
                }
                rest => rest,
            };
            contained_runner_call(arguments)
                || matches!(arguments, [flag, rest @ ..] if flag == "--no-install" && contained_runner_call(rest))
        }
        "vitest" => crate::contained_argv::vitest_runs_once(arguments),
        "jest" => jest_contained_call(arguments),
        "mocha" => mocha_contained_call(arguments),
        "ava" => ava_contained_call(arguments),
        "jasmine" => jasmine_contained_call(arguments),
        "qunit" => qunit_contained_call(arguments),
        "uvu" => uvu_contained_call(arguments),
        "tape" => tape_contained_call(arguments),
        "tsd" => tsd_contained_call(arguments),
        "tap" => tap_contained_call(arguments),
        "borp" => borp_contained_call(arguments),
        "poku" => poku_contained_call(arguments),
        "lab" => lab_contained_call(arguments),
        "cucumber-js" => cucumber_contained_call(arguments),
        "node" | "nodejs" => local_runner_entry_call(arguments),
        _ => false,
    };
    if runner {
        return Some("native_vitest_readonly_containment_required");
    }
    if matches!(super::executable_basename(executable), "node" | "nodejs")
        && arguments
            .first()
            .is_some_and(|argument| argument == "--test")
    {
        return Some("native_node_test_readonly_containment_required");
    }
    None
}
