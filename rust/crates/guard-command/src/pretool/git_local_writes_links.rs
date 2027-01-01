//! Links a local Git write brings into the working tree.
//!
//! The other steps of a chain are proven against the files as they are before
//! the chain runs. A write that checks out, merges or replays another revision
//! can turn a plain file, or a directory above it, into a link, and a read
//! after it then opens whatever the link names. A chain with a step that may
//! open files therefore settles only when no revision its writes bring in
//! holds a link the working tree does not already have. Git's own reads show
//! a link as its text and never open what it names.

use super::super::super::contained_wrapper::output_filters;
use super::super::super::git_session_probe::Probe;
use super::super::{merge, rebase};
use crate::{CanonicalCommandV1, CommandSegmentV1};

/// Stash entries read for one restore. An earlier `git stash` in the same
/// chain shifts them, so every entry up to the one named counts.
const MAX_STASH_ENTRIES: usize = 8;
const LINK: &str = "120000";

/// Whether no step of `model` can open a link one of `writes` brings in.
pub(in super::super) fn unopened(
    probe: &Probe,
    model: &CanonicalCommandV1,
    writes: &[(usize, &[&str])],
) -> bool {
    let opens = model.segments.iter().any(opens_files);
    if !opens {
        return true;
    }
    // Every commit the chain may have checked out so far.
    let mut tips = vec!["HEAD".to_string()];
    writes
        .iter()
        .enumerate()
        .all(|(order, (index, _))| brings_none(probe, &model.segments[*index], order, &mut tips))
}

/// Programs whose words are never the names of files to open.
const OPENS_NOTHING: &[&str] = &["echo", "false", "printf", "pwd", "sleep", "true"];

/// Whether a step may open a file by name. A filter behind a pipe that names
/// no file (`git merge main | tail -4`) reads only what the pipe carries.
fn opens_files(segment: &CommandSegmentV1) -> bool {
    let Some(program) = segment.executable.as_deref() else {
        return true;
    };
    if matches!(program, "git" | "cd") {
        return false;
    }
    let plain = segment.wrapper_chain.is_empty()
        && !segment.path_overridden
        && !segment.text.contains(['<', '$', '`']);
    let filters = || {
        segment.pipeline_index > 0
            && match program {
                "head" | "tail" => output_filters::head_tail_arguments(&segment.arguments),
                _ => output_filters::matcher_stage(program, &segment.arguments),
            }
    };
    !(plain && (OPENS_NOTHING.contains(&program) || filters()))
}

fn brings_none(
    probe: &Probe,
    original: &CommandSegmentV1,
    order: usize,
    tips: &mut Vec<String>,
) -> bool {
    let stripped = super::super::super::segment_proof::without_quiet_stderr(original);
    let segment = stripped.as_ref().unwrap_or(original);
    let words: Vec<&str> = segment.arguments.iter().map(String::as_str).collect();
    let Some((verb, rest)) = words.split_first() else {
        return false;
    };
    match crate::command_compatibility::canonical_git_subcommand(verb) {
        // These leave every file in the working tree as it is, or remove it.
        "add" | "rm" | "commit" | "branch" | "reset" | "restore" => true,
        "merge" => merge::revisions(rest)
            .into_iter()
            .all(|revision| settled(revision, order) && checked_out(probe, revision, tips)),
        "cherry-pick" => merge::revisions(rest).into_iter().all(|revision| {
            settled(revision, order) && replayed(probe, &["--no-walk", revision], &[])
        }),
        "rebase" => rebase::upstream(rest).is_some_and(|upstream| {
            // A conflict leaves any one of the replayed commits checked out.
            let replays = replayed(probe, &["--not", upstream, "--not"], tips);
            replays && checked_out(probe, upstream, tips)
        }),
        "stash" => match rest {
            ["list" | "show", ..] => true,
            ["apply" | "pop", options @ ..] => restored(probe, options),
            _ => pushed(probe),
        },
        _ => match super::write_hooks(original) {
            Some((hooks, _)) if hooks.is_empty() => true,
            // A new branch at `HEAD` moves no file.
            Some((_, None)) => true,
            Some((_, Some(target))) => {
                checked_out(probe, "HEAD", tips)
                    && target
                        .commit(probe)
                        .is_some_and(|commit| checked_out(probe, &commit, tips))
            }
            None => false,
        },
    }
}

/// Whether `revision` names the same commit when its step runs as it does
/// now: an earlier write moves `HEAD` and the heads Git's operations keep.
fn settled(revision: &str, order: usize) -> bool {
    order == 0 || revision == "FETCH_HEAD" || !revision.contains("HEAD")
}

/// Whether `commit` holds no link that differs from the working tree. The
/// plumbing form compares without refreshing the index, so it runs no filter.
fn checked_out(probe: &Probe, commit: &str, tips: &mut Vec<String>) -> bool {
    tips.push(commit.to_string());
    let listed = probe.output(&[
        "--no-pager",
        "diff-index",
        "--raw",
        "-z",
        "--no-renames",
        "--no-relative",
        "--no-ext-diff",
        "--ignore-submodules=all",
        commit,
        "--",
    ]);
    listed.is_some_and(|output| !lists_link(&output, 0))
}

/// Whether none of the commits `selection` and `tips` name adds or changes a
/// link.
fn replayed(probe: &Probe, selection: &[&str], tips: &[String]) -> bool {
    let mut arguments = vec![
        "--no-pager",
        "log",
        "--format=tformat:",
        "--raw",
        "-z",
        "--no-renames",
        "--no-relative",
        "--no-ext-diff",
        "--no-show-signature",
        "--no-color",
        "--diff-merges=separate",
        "--root",
        "--ignore-submodules=all",
    ];
    arguments.extend(selection);
    arguments.extend(tips.iter().map(String::as_str));
    arguments.push("--");
    probe
        .output(&arguments)
        .is_some_and(|output| !lists_link(&output, 1))
}

/// A `git stash` puts `HEAD`, or with `--keep-index` the index, back into the
/// working tree.
fn pushed(probe: &Probe) -> bool {
    checked_out(probe, "HEAD", &mut Vec::new())
        && probe
            .output(&[
                "--no-pager",
                "diff-files",
                "--raw",
                "-z",
                "--no-renames",
                "--no-relative",
                "--no-ext-diff",
                "--ignore-submodules=all",
                "--",
            ])
            .is_some_and(|output| !lists_link(&output, 0))
}

/// `git stash apply` or `pop`: the entry's files and, in its third parent,
/// the untracked ones.
fn restored(probe: &Probe, options: &[&str]) -> bool {
    let named = options
        .iter()
        .find(|option| !option.starts_with('-'))
        .map_or("0", |name| {
            name.strip_prefix("stash@{")
                .and_then(|rest| rest.strip_suffix('}'))
                .unwrap_or(name)
        });
    let Ok(last) = named.parse::<usize>() else {
        return false;
    };
    last < MAX_STASH_ENTRIES
        && (0..=last).all(|entry| {
            let commit = |parent: &str| {
                let name = format!("refs/stash@{{{entry}}}{parent}^{{commit}}");
                probe.text(&["rev-parse", "--verify", "--quiet", &name])
            };
            let Some(kept) = commit("") else {
                // No such entry yet: an earlier step of the chain makes it
                // from the files the reads were proven against.
                return true;
            };
            checked_out(probe, &kept, &mut Vec::new())
                && commit("^3").is_none_or(|untracked| {
                    probe
                        .output(&["ls-tree", "-r", "-z", "--full-tree", &untracked])
                        .is_some_and(|output| {
                            !output
                                .split(|byte| *byte == 0)
                                .any(|entry| entry.starts_with(LINK.as_bytes()))
                        })
                })
        })
}

/// Whether a raw `-z` diff lists a link on the old (0) or new (1) side.
fn lists_link(output: &[u8], side: usize) -> bool {
    output.split(|byte| *byte == 0).any(|record| {
        let record = record.trim_ascii_start();
        record.strip_prefix(b":").is_some_and(|modes| {
            modes.split(|byte| *byte == b' ').nth(side) == Some(LINK.as_bytes())
        })
    })
}
