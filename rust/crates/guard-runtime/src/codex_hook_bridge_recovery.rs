//! The one way past a Guard daemon that cannot answer: the commands that
//! repair it.
//!
//! The hook tells an agent to run `hol-guard daemon repair`, and the same
//! hook would stop that command, because a hook with no daemon answer denies
//! every tool call. The agent could neither read the state of the daemon nor
//! mend it. This module lets exactly the documented recovery and diagnostic
//! commands through when, and only when, the daemon gave no verdict at all:
//! it was unreachable, or it reported that it could not finish a review.
//!
//! What it never does is decide for the daemon. A daemon that answered with a
//! policy verdict keeps it, a command that is not word-for-word one of the
//! listed forms stays denied, and a call that asks Codex to leave its sandbox
//! is not a recovery command. The program named must also be this install's
//! own launcher (see [`launcher`]).

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::{BridgeConfig, Prepared, Route, PRE_TOOL_USE};
use crate::codex_hook_response::codex_hook_response;
use crate::hook_env_stamp::dumps;
use crate::pyjson::PyVal;

/// Codex names its shell tool `exec_command` and carries the text in `cmd`;
/// other harnesses name it `Bash` and carry it in `command`.
const SHELL_TOOLS: [&str; 4] = ["Bash", "bash", "exec_command", "functions.exec_command"];
const GUARD_PROGRAM: &str = "hol-guard";

/// The only keys a recovery call may carry. Anything else could change what
/// runs: Codex's `exec_command` takes a model-supplied `shell` path and a
/// `login` flag, so a call that names one is not a recovery call.
const ALLOWED_INPUT_KEYS: [&str; 11] = [
    "command",
    "cmd",
    "workdir",
    "description",
    "timeout",
    "timeout_ms",
    "yield_time_ms",
    "max_output_tokens",
    "justification",
    "sandbox_permissions",
    "with_escalated_permissions",
];

/// The argument lists, after `hol-guard`, that read Guard's own state or
/// restart its daemon. Each one is read-only or repairs only Guard's own
/// runtime; none takes a path, a program or a home to act on.
const RECOVERY_ARGUMENTS: [&[&str]; 9] = [
    &["--version"],
    &["doctor"],
    &["doctor", "--json"],
    &["daemon", "status"],
    &["daemon", "status", "--json"],
    &["daemon", "repair"],
    &["daemon", "repair", "--json"],
    &["daemon", "recovery", "inspect"],
    &["daemon", "recovery", "inspect", "--json"],
];

/// Reason codes that say the daemon never reached a verdict, rather than
/// deciding against the call.
const NO_VERDICT_REASON_CODES: [&str; 22] = [
    "native_policy_not_ready",
    "native_policy_update_in_progress",
    "native_hook_event_unavailable",
    "native_pre_tool_unavailable",
    "native_overloaded",
    "native_hook_worker_unavailable",
    "native_hook_worker_unavailable_before_compatibility",
    "native_hook_worker_exception",
    "native_hook_edge_invalid_response",
    "native_hook_edge_unavailable",
    "native_command_extension_evaluation_failed",
    "native_command_extension_evaluation_timed_out",
    "daemon_hook_queue_capacity",
    "daemon_hook_deadline_exhausted",
    "daemon_hook_process_deadline_exhausted",
    "daemon_hook_process_not_ready",
    "daemon_hook_process_failed",
    "daemon_hook_process_guard_home_mismatch",
    "daemon_worker_exception",
    "native_approval_authority_busy",
    // Taking the authority lock failed; the authority itself was not judged.
    "native_approval_authority_lock_failed",
    "native_approval_authority_directory_lock_failed",
];

/// Whether `code` says the daemon could not decide, as opposed to refusing.
/// Integrity and provenance findings (a mismatch, a rollback, an invalid or
/// missing authority) are verdicts, so they are not listed.
pub(crate) fn is_no_verdict(code: &str) -> bool {
    NO_VERDICT_REASON_CODES.contains(&code)
}

/// The characters a recovery command may hold. Nothing here lets a shell
/// start a second command, expand a variable, redirect, glob or quote.
fn is_plain_word(word: &str) -> bool {
    !word.is_empty()
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// A recovery command: its program, bare or as an absolute path, and the
/// listed arguments after it.
struct Recovery {
    program: String,
    arguments: String,
}

fn parse(command: &str) -> Option<Recovery> {
    let (program, arguments) = match command.strip_prefix('\'') {
        Some(quoted) => {
            let (program, rest) = quoted.split_once('\'')?;
            if !Path::new(program).is_absolute() || program.contains('\n') {
                return None;
            }
            (program, rest.strip_prefix(' ')?)
        }
        None => {
            let (program, rest) = command.split_once(' ')?;
            let path = Path::new(program).is_absolute()
                && program.chars().all(launcher::plain_path_character);
            if program != GUARD_PROGRAM && !path {
                return None;
            }
            (program, rest)
        }
    };
    // Doubled, leading or trailing spaces, tabs and newlines are not the
    // documented spelling.
    let words: Vec<&str> = arguments.split(' ').collect();
    if words.iter().any(|word| !is_plain_word(word))
        || !RECOVERY_ARGUMENTS.contains(&words.as_slice())
    {
        return None;
    }
    Some(Recovery {
        program: program.to_owned(),
        arguments: arguments.to_owned(),
    })
}

/// Whether `command` is, word for word, one of the recovery commands.
#[cfg(test)]
pub(super) fn is_recovery_command(command: &str) -> bool {
    parse(command).is_some_and(|found| found.program == GUARD_PROGRAM)
}

#[cfg(test)]
pub(crate) fn is_recovery_call(data: &str) -> bool {
    recovery_call(data).is_some_and(|(found, _)| found.program == GUARD_PROGRAM)
}

/// The recovery command of a shell call that stays inside Codex's own sandbox
/// policy, with the folder it runs in. The event is checked by the caller
/// against the bridge's normalized event name.
fn recovery_call(data: &str) -> Option<(Recovery, Option<PathBuf>)> {
    let payload = serde_json::from_str::<Value>(data).ok()?;
    let tool = ["tool_name", "toolName"]
        .iter()
        .find_map(|key| payload.get(*key).and_then(Value::as_str));
    if !tool.is_some_and(|tool| SHELL_TOOLS.contains(&tool)) {
        return None;
    }
    let input = ["tool_input", "toolInput"]
        .iter()
        .find_map(|key| payload.get(*key))
        .and_then(Value::as_object)?;
    if input
        .keys()
        .any(|key| !ALLOWED_INPUT_KEYS.contains(&key.as_str()))
    {
        return None;
    }
    // A call that asks to run outside the sandbox is not a recovery step.
    let escalated = input
        .get("sandbox_permissions")
        .and_then(Value::as_str)
        .is_some_and(|value| value != "use_default")
        || input.get("with_escalated_permissions") == Some(&Value::Bool(true));
    if escalated {
        return None;
    }
    // Exactly one spelling of the command: a call that carries both keys
    // could show the reviewer one text and run the other.
    let text = match (input.get("command"), input.get("cmd")) {
        (Some(command), None) => command,
        (None, Some(cmd)) => cmd,
        _ => return None,
    };
    let found = parse(text.as_str()?)?;
    let cwd = payload
        .get("cwd")
        .and_then(Value::as_str)
        .map(PathBuf::from);
    let workdir = match input.get("workdir").and_then(Value::as_str) {
        Some(workdir) => cwd.as_ref().map_or_else(
            || Some(PathBuf::from(workdir)).filter(|path| path.is_absolute()),
            |cwd| Some(cwd.join(workdir)),
        ),
        None => cwd.or_else(process_folder),
    };
    Some((found, workdir))
}

#[cfg(test)]
thread_local! {
    pub(super) static SEARCH_PATH: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
    static RUNTIME: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
    static FOLDER: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Where a call that names no folder runs.
fn process_folder() -> Option<PathBuf> {
    // A test's own checkout may hold a built `hol-guard` of its own.
    #[cfg(test)]
    if let Some(path) = FOLDER.with(|path| path.borrow().clone()) {
        return Some(path);
    }
    std::env::current_dir().ok()
}

/// A pip-shaped install under `prefix`, made the one this thread sees: its
/// launcher is first on `PATH` and its runtime is the daemon's. Returns the
/// daemon-start command the install would record, which fails with `start`.
#[cfg(test)]
pub(crate) fn fake_install(prefix: &Path, start: &str) -> Vec<String> {
    // Python lays an environment out differently on Windows.
    let (scripts, library, suffix) = if cfg!(windows) {
        ("Scripts", "Lib/site-packages", ".exe")
    } else {
        ("bin", "lib/python3/site-packages", "")
    };
    let bin = prefix.join(scripts);
    let packages = prefix.join(library);
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(&packages).unwrap();
    for (name, body) in [("python", start), ("hol-guard", "exit 0")] {
        let path = bin.join(format!("{name}{suffix}"));
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    SEARCH_PATH.with(|path| *path.borrow_mut() = Some(bin.to_string_lossy().into_owned()));
    RUNTIME.with(|path| *path.borrow_mut() = Some(packages.join("native/guard-runtime")));
    let folder = prefix.join("work");
    std::fs::create_dir_all(&folder).unwrap();
    FOLDER.with(|path| *path.borrow_mut() = Some(folder));
    vec![
        bin.join(format!("python{suffix}"))
            .to_string_lossy()
            .into_owned(),
        "-c".to_owned(),
        format!("sys.path.insert(0, '{}')", packages.display()),
    ]
}

fn search_path() -> String {
    #[cfg(test)]
    if let Some(path) = SEARCH_PATH.with(|path| path.borrow().clone()) {
        return path;
    }
    std::env::var("PATH").unwrap_or_default()
}

fn judged(launchers: &Launchers, found: &Recovery, workdir: Option<&Path>) -> Launch {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let shell = Shell {
        workdir,
        search_path: &search_path(),
        home: home.as_deref(),
    };
    launchers.judge(&found.program, &shell)
}

/// Why a recovery command naming another program is refused.
fn refusal(installed: Option<&str>, arguments: &str) -> String {
    let next = installed.map_or_else(
        || "Ask the user to repair HOL Guard from a terminal.".to_owned(),
        |program| format!("Run `{program} {arguments}` instead."),
    );
    format!(
        "HOL Guard could not review this call, and the program it would start is not the \
installed HOL Guard, so it was blocked. {next}"
    )
}

fn runtime_executable() -> Option<PathBuf> {
    #[cfg(test)]
    if let Some(path) = RUNTIME.with(|path| path.borrow().clone()) {
        return Some(path);
    }
    std::env::current_exe().ok()
}

/// What the daemon answers a recovery command with: `None` for another call,
/// `Err` with the reason when the program is not the installed launcher.
pub(crate) fn daemon_recovery(data: &str) -> Option<Result<(), String>> {
    let (found, workdir) = recovery_call(data)?;
    let launchers = Launchers::from_runtime(&runtime_executable()?);
    Some(match judged(&launchers, &found, workdir.as_deref()) {
        Launch::Installed => Ok(()),
        Launch::Other(installed) => Err(refusal(installed.as_deref(), &found.arguments)),
    })
}

/// The answer that lets a recovery command run, saying why Guard did not
/// review it.
fn allow_recovery() -> String {
    let allow = PyVal::Dict(vec![(
        "permissionDecision".to_owned(),
        PyVal::Str("allow".to_owned()),
    )]);
    let response = vec![
        ("hookSpecificOutput".to_owned(), allow),
        (
            "systemMessage".to_owned(),
            PyVal::Str(
                "HOL Guard could not reach its daemon, so it did not review this call. It runs \
because it only reads or repairs Guard's own state; every other action stays blocked until the \
daemon answers."
                    .to_owned(),
            ),
        ),
    ];
    let mut text = String::new();
    dumps(
        &codex_hook_response(&response, PRE_TOOL_USE),
        true,
        false,
        &mut text,
    );
    text
}

fn deny_other_program(reason: String) -> String {
    let decision = PyVal::Dict(vec![
        (
            "hookEventName".to_owned(),
            PyVal::Str(PRE_TOOL_USE.to_owned()),
        ),
        (
            "permissionDecision".to_owned(),
            PyVal::Str("deny".to_owned()),
        ),
        ("permissionDecisionReason".to_owned(), PyVal::Str(reason)),
    ]);
    let response = vec![("hookSpecificOutput".to_owned(), decision)];
    let mut text = String::new();
    dumps(
        &codex_hook_response(&response, PRE_TOOL_USE),
        true,
        false,
        &mut text,
    );
    text
}

/// The route for a hook the daemon gave no verdict on: the recovery answer
/// for a recovery command, `None` for anything else.
pub(super) fn bootstrap_route(config: &BridgeConfig, prepared: &Prepared) -> Option<Route> {
    if prepared.event_name != PRE_TOOL_USE {
        return None;
    }
    let (found, workdir) = recovery_call(&prepared.data)?;
    let runtime = runtime_executable();
    let launchers = Launchers::for_install(&config.start_command, runtime.as_deref());
    Some(match judged(&launchers, &found, workdir.as_deref()) {
        Launch::Installed => Route::Respond(allow_recovery()),
        Launch::Other(installed) => Route::Respond(super::supervisor::unless_watch(
            config,
            deny_other_program(refusal(installed.as_deref(), &found.arguments)),
        )),
    })
}

/// The route for a daemon answer that says it could not decide, when the hook
/// is a recovery command. Any other answer is left to `route_response`.
pub(super) fn bootstrap_for_answer(
    config: &BridgeConfig,
    prepared: &Prepared,
    answer: &str,
) -> Option<Route> {
    let parsed: Value = serde_json::from_str(answer).ok()?;
    let code = parsed.get("reason_code")?.as_str()?;
    if !is_no_verdict(code) {
        return None;
    }
    bootstrap_route(config, prepared)
}

#[path = "codex_hook_bridge_recovery_launcher.rs"]
pub(crate) mod launcher;
use launcher::{Launch, Launchers, Shell};
