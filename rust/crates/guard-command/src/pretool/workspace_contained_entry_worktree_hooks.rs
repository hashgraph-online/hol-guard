//! Contained entry's hook check for `git worktree add`: the add runs
//! `post-checkout`, so a hook that would run keeps the review the command
//! had without the sandbox. The sandbox is a second wall, never a stand-in.
//!
//! The add goes to the sandbox only where nothing else in the command can
//! change what the check read: each segment is the plain add or a known
//! reader, and no hook would run. A script file or build target that adds a
//! worktree is not seen here.

use std::cell::OnceCell;
use std::path::Path;

use crate::pretool::git_local_writes::hooks::CHECKOUT_HOOKS;
use crate::pretool::git_session_probe::Probe;
use crate::pretool::post_merge_hook::{sets_an_alias, spelled, takes_a_value};
use crate::pretool::PathContext;
use crate::{CanonicalCommandV1, CommandSegmentV1};

/// How many aliases deep an expansion is followed before it counts as an add.
const ALIAS_DEPTH: u8 = 5;
/// Git's own commands a session commonly runs: an alias cannot replace one, so
/// none needs a configuration read.
const BUILTINS: [&str; 52] = [
    "add",
    "am",
    "apply",
    "archive",
    "bisect",
    "blame",
    "branch",
    "bundle",
    "cat-file",
    "check-ignore",
    "checkout",
    "cherry",
    "cherry-pick",
    "clean",
    "clone",
    "commit",
    "config",
    "describe",
    "diff",
    "fetch",
    "for-each-ref",
    "format-patch",
    "gc",
    "grep",
    "help",
    "init",
    "log",
    "ls-files",
    "ls-remote",
    "ls-tree",
    "merge",
    "merge-base",
    "mv",
    "notes",
    "pull",
    "push",
    "rebase",
    "reflog",
    "remote",
    "reset",
    "restore",
    "revert",
    "rev-list",
    "rev-parse",
    "rm",
    "shortlog",
    "show",
    "show-ref",
    "stash",
    "status",
    "switch",
    "tag",
];
/// Programs that only print what they read.
const READERS: [&str; 10] = [
    "cat", "date", "echo", "grep", "head", "ls", "printf", "pwd", "tail", "wc",
];
const GIT_READS: [&str; 8] = [
    "diff",
    "for-each-ref",
    "log",
    "ls-files",
    "rev-parse",
    "show",
    "show-ref",
    "status",
];

/// Whether an add in the command keeps its review: a hook would run, or
/// whether one would cannot be established.
pub(super) fn keeps_review(
    model: &CanonicalCommandV1,
    command_text: Option<&str>,
    context: PathContext<'_>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> bool {
    if program_keeps_review(model, context, execution_environment) {
        crate::pretool::screen_trace::step("wc_entry_worktree_hooks:101");
        return true;
    }
    let text = command_text.unwrap_or(&model.normalized_text);
    let probe = OnceCell::new();
    let probe = || {
        probe
            .get_or_init(|| Probe::new("git", &[], context, None, execution_environment))
            .as_ref()
    };
    // The values configuration gives an alias, the user's own included, or
    // `None` when it cannot be read.
    let alias = |name: &str| {
        let (effective, _) = probe()?.config()?;
        let key = format!("alias.{}", name.to_ascii_lowercase());
        Some(effective.get(&key).cloned().unwrap_or_default())
    };
    // A subcommand the shell has yet to expand could be the add. A command the
    // parser could not split has no segments, so nothing shows it only reads.
    let only_reads = !model.segments.is_empty() && model.segments.iter().all(reads_only);
    if !only_reads && expands_a_subcommand(text) {
        crate::pretool::screen_trace::step("wc_entry_worktree_hooks:121");
        return true;
    }
    let spellings = [text.to_owned(), model.normalized_text.clone()];
    let mentions = spellings
        .iter()
        .map(std::slice::from_ref)
        .chain(model.segments.iter().map(|segment| &segment.tokens[..]))
        .any(|words| reaches_add(&words_of(words), &alias, ALIAS_DEPTH));
    if !mentions {
        return false;
    }
    let substitutes = ["$(", "`", "<(", ">("]
        .iter()
        .any(|opening| text.contains(opening));
    let settled = !substitutes
        && !model.segments.is_empty()
        && model.wrapper_chain.is_empty()
        && model.segments.iter().all(|segment| {
            !writes_by_redirect(segment) && (plain_add(segment) || reads_only(segment))
        });
    !(settled && (!model.segments.iter().any(plain_add) || probe().is_some_and(hooks_inert)))
}

/// The same for an add an inline program spells, which no segment shows.
pub(in crate::pretool) fn program_keeps_review(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> bool {
    crate::pretool::script_content::programs_add_a_worktree(model, context)
        && !Probe::new("git", &[], context, None, execution_environment)
            .as_ref()
            .is_some_and(hooks_inert)
}

fn words_of(arguments: &[String]) -> Vec<String> {
    spelled(arguments).map(str::to_owned).collect()
}

/// Whether `words` spell `worktree add`, directly or through an alias.
fn reaches_add(words: &[String], alias: &dyn Fn(&str) -> Option<Vec<String>>, depth: u8) -> bool {
    if words
        .windows(2)
        .any(|pair| pair[0].rsplit('=').next() == Some("worktree") && pair[1] == "add")
    {
        crate::pretool::screen_trace::step("wc_entry_worktree_hooks:166");
        return true;
    }
    // Variables can give an alias too, and none of its text is in the words.
    let configured = words
        .iter()
        .any(|word| word.starts_with("GIT_CONFIG") && !word.starts_with("GIT_CONFIG_NOSYSTEM"));
    words.iter().enumerate().any(|(start, word)| {
        if word.rsplit('/').next() != Some("git") {
            return false;
        }
        let mut next = start + 1;
        let mut elsewhere = false;
        while let Some(option) = words.get(next).filter(|word| word.starts_with('-')) {
            elsewhere |= matches!(option.as_str(), "-C" | "--git-dir" | "--work-tree");
            let setting = match option.as_str() {
                "-c" | "--config-env" => words.get(next + 1).map(String::as_str),
                option => option.strip_prefix("--config-env="),
            };
            // The words that follow may be the alias's own.
            if setting.is_some_and(sets_an_alias) {
                crate::pretool::screen_trace::step("wc_entry_worktree_hooks:186");
                return true;
            }
            next += if takes_a_value(option) { 2 } else { 1 };
        }
        let Some(name) = words.get(next) else {
            return false;
        };
        if BUILTINS.contains(&name.as_str()) || name == "worktree" {
            return false;
        }
        // Another repository's aliases are not read here.
        let Some(values) = alias(name).filter(|_| !elsewhere && !configured) else {
            crate::pretool::screen_trace::step("wc_entry_worktree_hooks:198");
            return true;
        };
        values.iter().any(|value| {
            if depth == 0 {
                crate::pretool::screen_trace::step("wc_entry_worktree_hooks:202");
                return true;
            }
            let mut expansion = Vec::new();
            if !value.starts_with('!') {
                expansion.push("git".to_owned());
            }
            expansion.extend(words_of(std::slice::from_ref(value)));
            expansion.extend_from_slice(&words[next + 1..]);
            reaches_add(&expansion, alias, depth - 1)
        })
    })
}

/// Whether the word Git takes as its subcommand is written with an expansion.
/// Read from the issued text: the parsed words may have lost the `$`.
fn expands_a_subcommand(text: &str) -> bool {
    let mut words = text
        .split(|c: char| c.is_whitespace() || ";&|()\"'".contains(c))
        .filter(|word| !word.is_empty());
    while let Some(word) = words.next() {
        if word.rsplit('/').next() != Some("git") {
            continue;
        }
        while let Some(next) = words.next() {
            if takes_a_value(next) {
                words.next();
            } else if !next.starts_with('-') {
                if next.contains(['$', '`']) {
                    crate::pretool::screen_trace::step("wc_entry_worktree_hooks:230");
                    return true;
                }
                break;
            }
        }
    }
    false
}

/// The program named bare, with no assignment, wrapper or changed search path.
fn bare(segment: &CommandSegmentV1) -> Option<&str> {
    (segment.environment_names.is_empty()
        && !segment.path_overridden
        && segment.wrapper_chain.is_empty()
        && segment.tokens.first() == segment.executable.as_ref())
    .then_some(segment.executable.as_deref()?)
}

fn plain_add(segment: &CommandSegmentV1) -> bool {
    bare(segment) == Some("git")
        && matches!(segment.arguments.as_slice(), [verb, action, ..]
            if verb == "worktree" && action == "add")
}

fn reads_only(segment: &CommandSegmentV1) -> bool {
    match (bare(segment), segment.arguments.as_slice()) {
        (Some("git"), [verb, rest @ ..]) => {
            let writes_a_file = rest.iter().any(|word| word.starts_with("--output"));
            (GIT_READS.contains(&verb.as_str()) && !writes_a_file)
                || crate::pretool::screen_trace::step("wc_entry_worktree_hooks:259") || (verb == "worktree" && rest.first().is_some_and(|word| word == "list"))
        }
        (Some(program), _) => READERS.contains(&program),
        (None, _) => false,
    }
}

/// A redirect writes before its segment's program starts, a hook file too.
fn writes_by_redirect(segment: &CommandSegmentV1) -> bool {
    segment.tokens.iter().any(|token| {
        token.contains('>') && !super::DISCARDING_REDIRECTIONS.contains(&token.as_str())
    })
}

fn hooks_inert(probe: &Probe) -> bool {
    let Some((effective, _)) = probe.config() else {
        return false;
    };
    // A relative hooks directory is also read from the new tree, which the
    // commit being checked out decides and this check does not read.
    let relative = effective.get("core.hookspath").is_some_and(|values| {
        values
            .iter()
            .any(|value| !value.starts_with('~') && !Path::new(value).is_absolute())
    });
    // A hook set in configuration has no file to look for.
    let configured = effective.iter().any(|(key, values)| {
        key.starts_with("hook.")
            && key.ends_with(".event")
            && values.iter().any(|event| event == "post-checkout")
    });
    !relative && !configured && probe.hooks_inert(CHECKOUT_HOOKS.iter().copied())
}

#[cfg(all(test, unix))]
#[path = "workspace_contained_entry_worktree_hooks_tests.rs"]
mod tests;
