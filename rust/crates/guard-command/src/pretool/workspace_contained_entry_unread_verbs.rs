//! What a program named in an unread command would change: the shared
//! lists, and for programs with verbs the forms that only read.

use super::super::{hint_program, GUARD_PROGRAMS, MUTATING_PROGRAMS, OUTPUT_OPTION_PROGRAMS};
use super::lexer::HIDDEN;
use super::{Verdict, HIDDEN_WORD};

/// Programs that act on other processes or the machine's services.
const PROCESS_PROGRAMS: [&str; 9] = [
    "crontab",
    "kill",
    "killall",
    "launchctl",
    "pkill",
    "reboot",
    "service",
    "shutdown",
    "systemctl",
];
/// Git verbs that only read, or add to history without rewriting it.
const QUIET_GIT_VERBS: [&str; 19] = [
    "add",
    "blame",
    "cat-file",
    "check-ignore",
    "commit",
    "describe",
    "diff",
    "for-each-ref",
    "grep",
    "log",
    "ls-files",
    "ls-tree",
    "merge-base",
    "rev-list",
    "rev-parse",
    "shortlog",
    "show",
    "show-ref",
    "status",
];
/// Programs that act through a verb, each with the forms that only read,
/// build or test. Any other form, or an option in front of it, is a change.
pub(super) const QUIET_FORMS: [(&str, &str); 15] = [
    ("apt", "list search show policy"),
    ("apt-get", "check"),
    ("brew", "list info search deps outdated config --version --prefix"),
    ("bun", "run test --version"),
    ("cargo", "build check test clippy tree metadata run bench doc nextest --version"),
    ("docker", "ps images logs inspect version info compose:ps compose:logs compose:config"),
    ("gh", "pr:view pr:list pr:diff pr:checks pr:status issue:view issue:list issue:status repo:view repo:list run:view run:list run:watch release:view release:list workflow:view workflow:list search auth:status"),
    ("helm", "list status get history version template lint show"),
    ("kubectl", "get describe logs version explain"),
    ("npm", "run test ls list view outdated why info --version"),
    ("pip", "list show freeze check"),
    ("pip3", "list show freeze check"),
    ("pnpm", "run test ls list view outdated why info --version"),
    ("terraform", "validate version show output"),
    ("yarn", "run test list info why --version"),
];
/// Git options that run a program or rewrite history, in any shortening Git takes.
const GIT_LOUD_OPTIONS: [&str; 5] = [
    "--amend",
    "--ext-diff",
    "--filters",
    "--open-files-in-pager",
    "--textconv",
];
pub(super) fn named(name: &str, arguments: &[String]) -> bool {
    match name {
        "find" => arguments
            .iter()
            .enumerate()
            .any(|(at, word)| match word.as_str() {
                "-delete" | "-ok" | "-okdir" | "-fprint" | "-fprint0" | "-fprintf" | "-fls" => true,
                "-exec" | "-execdir" => arguments
                    .get(at + 1)
                    .is_none_or(|program| !super::XARGS_READERS.contains(&program.as_str())),
                _ => false,
            }),
        "sed" => !prints_only(arguments),
        _ => {
            hint_program(name)
                || crate::pretool::screen_trace::step("wc_entry_unread_verbs:84") || MUTATING_PROGRAMS.contains(&name)
                || crate::pretool::screen_trace::step("wc_entry_unread_verbs:85") || PROCESS_PROGRAMS.contains(&name)
                || crate::pretool::screen_trace::step("wc_entry_unread_verbs:86") || GUARD_PROGRAMS.contains(&name)
                || crate::pretool::screen_trace::step("wc_entry_unread_verbs:87") || (OUTPUT_OPTION_PROGRAMS.contains(&name)
                    && arguments.iter().any(|word| {
                        word.starts_with("--output")
                            || crate::pretool::screen_trace::step("wc_entry_unread_verbs:90") || (word.starts_with('-') && word.contains('o'))
                    }))
        }
    }
}

/// `sed -n` whose one script only prints the lines it addresses.
fn prints_only(arguments: &[String]) -> bool {
    let [quiet, script, files @ ..] = arguments else {
        return false;
    };
    quiet == "-n"
        && script.ends_with('p')
        && script
            .bytes()
            .all(|byte| byte.is_ascii_digit() || b",;$p".contains(&byte))
        && files.iter().all(|word| !word.starts_with('-'))
}

pub(super) fn verb(arguments: &[String], quiet: &str) -> Option<Verdict> {
    // A toolchain choice such as `cargo +stable` stands before the verb.
    let mut words = arguments.iter().skip_while(|word| word.starts_with('+'));
    let verb = words.next()?;
    let noun = words.next().map(String::as_str).unwrap_or_default();
    if verb.contains(HIDDEN) {
        return HIDDEN_WORD;
    }
    let pair = format!("{verb}:{noun}");
    let listed = quiet
        .split_ascii_whitespace()
        .any(|form| form == verb || form == pair);
    (!listed).then_some(Verdict::Named)
}

pub(super) fn git(mut arguments: &[String]) -> Option<Verdict> {
    while let Some(option) = arguments.first().filter(|word| word.starts_with('-')) {
        let takes = match option.as_str() {
            "-C" | "--git-dir" | "--work-tree" => 2,
            "--no-pager" | "-P" | "--version" | "--no-optional-locks" => 1,
            _ if option.starts_with("--git-dir=") || option.starts_with("--work-tree=") => 1,
            // `-c` can name a program for Git to run.
            _ => return Some(Verdict::Named),
        };
        arguments = arguments.get(takes..).unwrap_or_default();
    }
    let (verb, rest) = arguments.split_first()?;
    if verb.contains(HIDDEN) {
        return HIDDEN_WORD;
    }
    let loud = rest.iter().any(|word| {
        word.starts_with("--output")
            || crate::pretool::screen_trace::step("wc_entry_unread_verbs:141") || (verb == "grep"
                && word.starts_with('-')
                && !word.starts_with("--")
                && word.contains('O'))
            || crate::pretool::screen_trace::step("wc_entry_unread_verbs:145") || (word.len() > 3
                && GIT_LOUD_OPTIONS
                    .iter()
                    .any(|option| option.starts_with(word.split('=').next().unwrap_or(word))))
    });
    (loud || !QUIET_GIT_VERBS.contains(&verb.as_str())).then_some(Verdict::Named)
}
