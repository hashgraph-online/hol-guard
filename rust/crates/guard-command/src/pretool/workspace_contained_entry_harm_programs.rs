//! Programs held for what they do: unread code (D2), remote services (D3),
//! process control (D4) and Git history or settings (D6). These are deny
//! lists: a program on none of them runs in the sandbox.

use super::super::super::started::{scripts, SHELLS, TAKES_NO_COMMAND};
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

/// Shells whose `-c` text the parser does not read as a command.
const UNREAD_SHELLS: &[&str] = &["csh", "fish", "ksh", "mksh", "tcsh"];

pub(super) fn held(name: &str, segment: &CommandSegmentV1) -> bool {
    let arguments: Vec<&str> = segment.arguments.iter().map(String::as_str).collect();
    CONTROL_PROGRAMS.contains(&name)
        || crate::pretool::screen_trace::step("wc_entry_harm_programs:75") || REMOTE_CLIENTS.contains(&name)
        || crate::pretool::screen_trace::step("wc_entry_harm_programs:76") || (hint_program(name) && !(name == "rsync" && local_copy(segment)))
        || crate::pretool::screen_trace::step("wc_entry_harm_programs:77") || acts_on_a_remote_service(segment)
        || crate::pretool::screen_trace::step("wc_entry_harm_programs:78") || runs_unread_code(name, &arguments)
        || crate::pretool::screen_trace::step("wc_entry_harm_programs:79") || searches_hidden_files(name, &arguments)
        || crate::pretool::screen_trace::step("wc_entry_harm_programs:80") || hands_over_a_shell(name, segment)
        || crate::pretool::screen_trace::step("wc_entry_harm_programs:81") || (UNREAD_SHELLS.contains(&name) && !scripts(name, segment).is_empty())
        || crate::pretool::screen_trace::step("wc_entry_harm_programs:82") || changes_a_database(name, &arguments)
        || crate::pretool::screen_trace::step("wc_entry_harm_programs:83") || reads_piped_code(name, &arguments, segment.pipeline_index)
        || crate::pretool::screen_trace::step("wc_entry_harm_programs:84") || (name == "brew" && arguments.first() == Some(&"services"))
        || crate::pretool::screen_trace::step("wc_entry_harm_programs:85") || (name == "git" && git_changes_records(&arguments))
}

/// Whether what a pipe carries is run: by an interpreter or shell that names
/// no script, also behind a program that starts it, by a line editor, or as
/// the rules of a build. Nothing reads it first.
fn reads_piped_code(name: &str, arguments: &[&str], position: usize) -> bool {
    use crate::pretool::script_content::{is_interpreter, runs_standard_input};
    if position == 0 {
        return false;
    }
    if is_interpreter(name) {
        return runs_standard_input(name, arguments);
    }
    match name {
        "ed" | "ex" | "red" => true,
        "gmake" | "make" => arguments.iter().enumerate().any(|(at, word)| {
            let file = match *word {
                "-f" | "--file" | "--makefile" => arguments.get(at + 1).copied(),
                _ => ["--file=", "--makefile=", "-f"]
                    .iter()
                    .find_map(|option| word.strip_prefix(option)),
            };
            matches!(file, Some("-" | "/dev/stdin" | "/dev/fd/0"))
        }),
        _ if TAKES_NO_COMMAND.contains(&name) => false,
        _ => arguments.iter().enumerate().any(|(at, word)| {
            let program = super::super::super::super::executable_basename(word);
            runs_standard_input(program, &arguments[at + 1..])
        }),
    }
}

fn local_copy(segment: &CommandSegmentV1) -> bool {
    crate::pretool::rsync_local::local_copy_segment(segment)
}

/// Code no screen reads: `eval`, sourced text, and the arguments that make a
/// local program start another one.
fn runs_unread_code(name: &str, arguments: &[&str]) -> bool {
    match name {
        "eval" | "source" | "." => true,
        "awk" | "gawk" | "mawk" | "nawk" => super::awk::runs_unread_code(arguments),
        "sed" | "tar" | "rg" | "sort" | "zip" => {
            crate::command_effect_reach::programs::runs_other_programs(name, arguments)
        }
        _ => false,
    }
}

/// A content search told to read hidden files, `.env` among them.
fn searches_hidden_files(name: &str, arguments: &[&str]) -> bool {
    if name != "rg" || arguments.contains(&"--files") {
        return false;
    }
    let mut unrestricted = 0usize;
    for word in arguments {
        if matches!(*word, "--hidden" | "-.") {
            crate::pretool::screen_trace::step("wc_entry_harm_programs:143");
            return true;
        }
        if *word == "--unrestricted" {
            unrestricted += 1;
        } else if let Some(cluster) = word.strip_prefix('-').filter(|w| !w.starts_with('-')) {
            // What follows a letter that takes a value is that value.
            for letter in cluster.chars() {
                match letter {
                    '.' => return true,
                    'u' => unrestricted += 1,
                    'A' | 'B' | 'C' | 'E' | 'M' | 'T' | 'd' | 'e' | 'f' | 'g' | 'j' | 'm' | 'r'
                    | 't' => break,
                    _ => {}
                }
            }
        }
    }
    unrestricted > 1
}

/// Whether an unlisted program is handed a shell and a command for it, as
/// `caffeinate sh -c` is, whatever options stand before the command.
fn hands_over_a_shell(name: &str, segment: &CommandSegmentV1) -> bool {
    !SHELLS.contains(&name) && !scripts(name, segment).is_empty()
}

/// A local database told to change what it holds, or given its statements
/// where they cannot be read.
fn changes_a_database(name: &str, arguments: &[&str]) -> bool {
    const WRITES: &[&str] = &[
        "alter", "attach", "create", "delete", "drop", "insert", "reindex", "replace", "truncate",
        "update", "vacuum",
    ];
    if name != "sqlite3" {
        return false;
    }
    let mut operands = arguments.iter().filter(|word| !word.starts_with('-'));
    if operands.next().is_none() {
        return false;
    }
    let statements: Vec<String> = operands.map(|word| word.to_ascii_lowercase()).collect();
    statements.is_empty()
        || crate::pretool::screen_trace::step("wc_entry_harm_programs:185") || statements.iter().any(|statement| {
            statement.trim_start_matches(['"', '\'']).starts_with('.')
                || crate::pretool::screen_trace::step("wc_entry_harm_programs:187") || statement
                    .split(|c: char| !c.is_ascii_alphabetic())
                    .any(|word| WRITES.contains(&word))
        })
}

/// Global options that take no value.
const GIT_FLAGS: &[&str] = &[
    "--bare",
    "--exec-path",
    "--glob-pathspecs",
    "--help",
    "--html-path",
    "--icase-pathspecs",
    "--info-path",
    "--literal-pathspecs",
    "--man-path",
    "--no-advice",
    "--no-lazy-fetch",
    "--no-optional-locks",
    "--no-pager",
    "--no-replace-objects",
    "--noglob-pathspecs",
    "--paginate",
    "--version",
    "-P",
    "-h",
    "-p",
    "-v",
];
/// Global options that take a value, as the next word or after `=`.
const GIT_VALUED: &[&str] = &["--attr-source", "--git-dir", "--namespace", "--work-tree"];

/// The subcommand and its arguments, past the global options. `None` when an
/// option there is unknown or names a program or configuration Git would run
/// or load.
pub(super) fn git_command<'a, 'w>(
    mut arguments: &'a [&'w str],
) -> Option<(&'w str, &'a [&'w str])> {
    while let Some(option) = arguments.first().filter(|word| word.starts_with('-')) {
        let attached = option
            .split_once('=')
            .is_some_and(|(name, _)| GIT_VALUED.contains(&name));
        let takes = match *option {
            "-C" => 2,
            "-c" => {
                let setting = arguments.get(1).map(|word| word.to_ascii_lowercase());
                if setting.is_none_or(|setting| runs_a_program(&setting)) {
                    crate::pretool::screen_trace::step("wc_entry_harm_programs:235");
                    return None;
                }
                2
            }
            word if GIT_VALUED.contains(&word) => 2,
            word if attached || GIT_FLAGS.contains(&word) => 1,
            _ => return None,
        };
        arguments = arguments.get(takes..).unwrap_or_default();
    }
    Some(
        arguments
            .split_first()
            .map_or(("", arguments), |(verb, rest)| (*verb, rest)),
    )
}

/// Subcommands that only read, or only add objects and commits. The files
/// `archive`, `bundle`, `diff` and `format-patch` write are judged with the
/// other output files.
const GIT_READS_OR_ADDS: &[&str] = &[
    "",
    "add",
    "annotate",
    "archive",
    "blame",
    "bundle",
    "cat-file",
    "check-attr",
    "check-ignore",
    "check-mailmap",
    "check-ref-format",
    "cherry",
    "column",
    "commit-tree",
    "count-objects",
    "describe",
    "diff",
    "diff-files",
    "diff-index",
    "diff-tree",
    "for-each-ref",
    "format-patch",
    "fsck",
    "get-tar-commit-id",
    "grep",
    "hash-object",
    "help",
    "log",
    "ls-files",
    "ls-tree",
    "merge-base",
    "merge-tree",
    "mktag",
    "mktree",
    "name-rev",
    "patch-id",
    "range-diff",
    "rev-list",
    "rev-parse",
    "shortlog",
    "show",
    "show-branch",
    "show-ref",
    "stage",
    "status",
    "stripspace",
    "var",
    "verify-commit",
    "verify-pack",
    "verify-tag",
    "version",
    "whatchanged",
    "write-tree",
];

/// Whether a `branch` flag only lists or creates.
fn branch_flag_keeps(word: &str) -> bool {
    const LONG: &[&str] = &[
        "--abbrev",
        "--all",
        "--color",
        "--column",
        "--contains",
        "--format",
        "--ignore-case",
        "--list",
        "--merged",
        "--no-abbrev",
        "--no-color",
        "--no-column",
        "--no-contains",
        "--no-merged",
        "--no-track",
        "--points-at",
        "--quiet",
        "--remotes",
        "--show-current",
        "--sort",
        "--track",
        "--verbose",
    ];
    if word.starts_with("--") {
        let name = word.split_once('=').map_or(word, |(name, _)| name);
        return LONG.contains(&name);
    }
    word.len() > 1 && word[1..].chars().all(|letter| "ailqrtv".contains(letter))
}

/// Whether a Git call changes history, references, configuration, hooks or
/// worktrees. Every subcommand not known to only read or add, an alias among
/// them, counts as one that does.
fn git_changes_records(arguments: &[&str]) -> bool {
    let Some((verb, rest)) = git_command(arguments) else {
        crate::pretool::screen_trace::step("wc_entry_harm_programs:349");
        return true;
    };
    let has = |words: &[&str]| rest.iter().any(|word| words.contains(word));
    let operands = || rest.iter().filter(|word| !word.starts_with('-'));
    let first = operands().next().copied();
    match verb {
        "bisect" => first != Some("log"),
        "commit" => rest.iter().any(|word| word.starts_with("--am")),
        "branch" => rest
            .iter()
            .any(|word| word.starts_with('-') && !branch_flag_keeps(word)),
        "tag" => first.is_some() && !has(&["-l", "--list"]),
        "config" => {
            !(has(&["--get", "--get-all", "--get-regexp", "--list", "-l"])
                || crate::pretool::screen_trace::step("wc_entry_harm_programs:363") || matches!(first, Some("get" | "list")))
                && (operands().count() > 1 || has(&["--unset", "--unset-all", "--remove-section"]))
        }
        "remote" => first.is_some_and(|word| !matches!(word, "show" | "get-url")),
        "worktree" => first.is_some_and(|word| word != "list"),
        // Without a verb, or with an option in its place, it saves. The first
        // word alone is the verb, so a message is never read as one.
        "stash" => rest.first().is_some_and(|word| {
            !word.starts_with('-')
                && !matches!(
                    *word,
                    "apply" | "create" | "list" | "push" | "save" | "show"
                )
        }),
        "reflog" => matches!(first, Some("expire" | "delete")),
        "notes" => first.is_some_and(|word| !matches!(word, "list" | "show")),
        "interpret-trailers" => has(&["--in-place"]),
        "merge-file" => !has(&["-p", "--stdout"]),
        _ => !GIT_READS_OR_ADDS.contains(&verb),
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
