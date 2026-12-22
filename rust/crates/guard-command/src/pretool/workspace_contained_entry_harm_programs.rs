//! Programs held for what they do: unread code (D2), remote services (D3),
//! process control (D4) and Git history or settings (D6). These are deny
//! lists: a program on none of them runs in the sandbox.

use super::super::remote::{acts_on_a_remote_service, hint_program};
use crate::CommandSegmentV1;

/// Clients of remote services and databases beyond the shared lists.
const REMOTE_CLIENTS: &[&str] = &[
    "bq",
    "consul",
    "createdb",
    "createuser",
    "dig",
    "dropdb",
    "dropuser",
    "etcdctl",
    "fly",
    "host",
    "influx",
    "mysqladmin",
    "nslookup",
    "pg_isready",
    "ping",
    "ssh-keyscan",
    "stripe",
    "vault",
    "wrangler",
];
/// Signals, services, containers, schedules and processes left running.
const CONTROL_PROGRAMS: &[&str] = &[
    "at",
    "batch",
    "busctl",
    "colima",
    "crontab",
    "dbus-send",
    "disown",
    "docker",
    "docker-compose",
    "gdbus",
    "halt",
    "kill",
    "killall",
    "launchctl",
    "loginctl",
    "nerdctl",
    "nohup",
    "open",
    "pg_ctl",
    "pg_ctlcluster",
    "pkill",
    "pm2",
    "podman",
    "rc-service",
    "reboot",
    "service",
    "setsid",
    "shutdown",
    "skill",
    "supervisorctl",
    "systemctl",
    "systemd-run",
    "taskkill",
    "xdg-open",
];

/// Destructive programs a wrapper on no list may be handed by name.
const WRAPPED: &[&str] = &[
    "crontab",
    "dd",
    "git",
    "kill",
    "killall",
    "launchctl",
    "pkill",
    "reboot",
    "rm",
    "rmdir",
    "shred",
    "shutdown",
    "systemctl",
    "truncate",
    "unlink",
];
/// Programs whose arguments are text or names, never a command they run.
const TAKES_NO_COMMAND: &[&str] = &[
    "[", "ag", "cat", "diff", "echo", "egrep", "fgrep", "file", "git", "grep", "head", "ls", "man",
    "mkdir", "printf", "rg", "rm", "stat", "tail", "test", "touch", "type", "wc", "whereis",
    "which",
];

/// Each destructive command named in the arguments of `segment`, as the call
/// a wrapper such as `caffeinate` or `busybox` would make. A program that is
/// merely unknown names none and is not held for it.
pub(super) fn wrapped<'a>(
    name: &str,
    segment: &'a CommandSegmentV1,
) -> impl Iterator<Item = (&'a str, CommandSegmentV1)> {
    let arguments: &[String] = if TAKES_NO_COMMAND.contains(&name) {
        &[]
    } else {
        &segment.arguments
    };
    arguments
        .iter()
        .enumerate()
        .filter_map(move |(index, word)| {
            let program = super::super::super::super::executable_basename(word);
            WRAPPED.contains(&program).then(|| {
                let mut inner = segment.clone();
                inner.executable = Some(program.to_owned());
                inner.arguments = arguments[index + 1..].to_vec();
                inner.tokens = arguments[index..].to_vec();
                (program, inner)
            })
        })
}

pub(super) fn held(name: &str, segment: &CommandSegmentV1) -> bool {
    let arguments: Vec<&str> = segment.arguments.iter().map(String::as_str).collect();
    CONTROL_PROGRAMS.contains(&name)
        || REMOTE_CLIENTS.contains(&name)
        || (hint_program(name) && !(name == "rsync" && local_copy(segment)))
        || acts_on_a_remote_service(segment)
        || runs_unread_code(name, &arguments)
        || searches_hidden_files(name, &arguments)
        || (name == "brew" && arguments.first() == Some(&"services"))
        || (name == "git" && git_changes_records(&arguments))
}

fn local_copy(segment: &CommandSegmentV1) -> bool {
    crate::pretool::rsync_local::local_copy_segment(segment)
}

/// Code no screen reads: `eval`, sourced text, and the arguments that make a
/// local program start another one.
fn runs_unread_code(name: &str, arguments: &[&str]) -> bool {
    match name {
        "eval" | "source" | "." => true,
        "awk" | "gawk" | "mawk" | "nawk" => arguments
            .iter()
            .any(|word| word.contains("system") || word.contains("| \"") || word.contains("|&")),
        "sed" | "tar" | "rg" | "sort" | "zip" => {
            crate::command_effect_reach::programs::runs_other_programs(name, arguments)
        }
        _ => false,
    }
}

/// A content search told to read hidden files, `.env` among them.
fn searches_hidden_files(name: &str, arguments: &[&str]) -> bool {
    name == "rg"
        && !arguments.contains(&"--files")
        && arguments.iter().any(|word| {
            matches!(*word, "--hidden" | "-.")
                || (word.starts_with('-') && !word.starts_with("--") && word.contains("uu"))
        })
}

/// The subcommand and its arguments, past the global options. `None` when an
/// option there names a program or configuration Git would run or load.
pub(super) fn git_command<'a, 'w>(
    mut arguments: &'a [&'w str],
) -> Option<(&'w str, &'a [&'w str])> {
    while let Some(option) = arguments.first().filter(|word| word.starts_with('-')) {
        if option.starts_with("--exec-path=") || option.starts_with("--config-env") {
            return None;
        }
        let takes = match *option {
            "-C" | "--git-dir" | "--work-tree" => 2,
            "-c" => {
                let setting = arguments.get(1).map(|word| word.to_ascii_lowercase());
                if setting.is_none_or(|setting| runs_a_program(&setting)) {
                    return None;
                }
                2
            }
            _ => 1,
        };
        arguments = arguments.get(takes..).unwrap_or_default();
    }
    Some(
        arguments
            .split_first()
            .map_or(("", arguments), |(verb, rest)| (*verb, rest)),
    )
}

/// Whether a Git call changes history, references, configuration, hooks or
/// worktrees. `add` and a plain `commit` only add to them.
fn git_changes_records(arguments: &[&str]) -> bool {
    let Some((verb, rest)) = git_command(arguments) else {
        return true;
    };
    let has = |words: &[&str]| rest.iter().any(|word| words.contains(word));
    let operands = || rest.iter().filter(|word| !word.starts_with('-'));
    let first = operands().next().copied();
    match verb {
        "am" | "apply" | "checkout" | "cherry-pick" | "clean" | "clone" | "fetch"
        | "filter-branch" | "filter-repo" | "gc" | "init" | "maintenance" | "merge" | "mv"
        | "prune" | "pull" | "push" | "rebase" | "repack" | "replace" | "reset" | "restore"
        | "revert" | "rm" | "sparse-checkout" | "submodule" | "switch" | "symbolic-ref"
        | "update-index" | "update-ref" => true,
        "difftool" | "mergetool" => true,
        "bisect" => first != Some("log"),
        "commit" => rest.iter().any(|word| word.starts_with("--am")),
        "branch" => has(&[
            "-d", "-D", "-m", "-M", "-f", "--delete", "--move", "--force",
        ]),
        "tag" => first.is_some() && !has(&["-l", "--list"]),
        "config" => {
            !has(&[
                "--get",
                "--get-all",
                "--get-regexp",
                "--list",
                "-l",
                "get",
                "list",
            ]) && (operands().count() > 1 || has(&["--unset", "--unset-all", "--remove-section"]))
        }
        "remote" => first.is_some_and(|word| !matches!(word, "show" | "get-url")),
        "worktree" => first.is_some_and(|word| word != "list"),
        "stash" => !matches!(first, Some("list" | "show")),
        "reflog" => matches!(first, Some("expire" | "delete")),
        "notes" => first.is_some_and(|word| !matches!(word, "list" | "show")),
        _ => false,
    }
}

/// A `-c` setting that names a program for Git to run.
fn runs_a_program(setting: &str) -> bool {
    [
        "alias.",
        "core.askpass",
        "core.editor",
        "core.fsmonitor",
        "core.hookspath",
        "core.pager",
        "core.sshcommand",
        "credential.",
        "diff.",
        "filter.",
        "gpg.",
        "merge.",
        "difftool.",
        "http.",
        "include.",
        "includeif.",
        "interactive.",
        "mergetool.",
        "pager.",
        "protocol.",
        "receive.",
        "remote.",
        "sequence.",
        "submodule.",
        "uploadpack.",
        "url.",
    ]
    .iter()
    .any(|prefix| setting.starts_with(prefix))
}
