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
use super::super::{forms, merge, rebase};
use crate::{CanonicalCommandV1, CommandSegmentV1};

/// Stash entries read for one restore. Earlier stash steps in the same chain
/// shift them either way, so every entry the name may reach counts.
const MAX_STASH_ENTRIES: usize = 8;
const LINK: &str = "120000";
/// The commits of a stash entry: its files, its index and its untracked files.
type StashEntry = (String, String, Option<String>);
/// A comparison with the working tree can pass a file through its clean
/// filter when timestamps do not settle it. Git LFS is the only filter the
/// configuration proof lets through; an empty command starts no program.
const NO_FILTER: [&str; 8] = [
    "-c",
    "filter.lfs.clean=",
    "-c",
    "filter.lfs.process=",
    "-c",
    "filter.lfs.required=false",
    "-c",
    "core.fsmonitor=false",
];

/// Whether no step of `model` can open a link one of `writes` brings in.
pub(in super::super) fn unopened(
    probe: &Probe,
    model: &CanonicalCommandV1,
    writes: &[(usize, &[&str])],
) -> bool {
    let written = |index: usize| writes.iter().any(|(write, _)| *write == index);
    let first = writes.iter().map(|(index, _)| *index).min().unwrap_or(0);
    // A read the shell finished before the first write saw the files the
    // proof saw. Across a pipe or `&` the two may run at once.
    let finished = |index: usize| {
        (index..first).all(|step| {
            super::super::super::worktree_add::separator_between(model, step, step + 1)
                .is_some_and(|separator| matches!(separator.trim(), "&&" | ";"))
        })
    };
    let opens = model.segments.iter().enumerate().any(|(index, segment)| {
        !written(index) && opens_files(segment) && !(index < first && finished(index))
    });
    if !opens {
        return true;
    }
    // Every commit the chain may have checked out so far.
    let mut tips = vec!["HEAD".to_string()];
    // Set once a step points a branch or the index at files nothing here has
    // read: a later step that fills the working tree may check those out.
    let (mut moved, mut committed) = (false, false);
    // A new branch takes its name from a tag or remote branch spelled alike.
    let mut created: Vec<&str> = Vec::new();
    writes.iter().enumerate().all(|(order, (index, _))| {
        let segment = &model.segments[*index];
        let words: Vec<&str> = segment.arguments.iter().map(String::as_str).collect();
        let Some((verb, rest)) = words.split_first() else {
            return false;
        };
        match crate::command_compatibility::canonical_git_subcommand(verb) {
            "reset" | "restore" => moved = true,
            "branch" if forms::branch_create(rest) => {
                created.extend(rest.iter().find(|word| !word.starts_with('-')));
            }
            "branch" => moved = true,
            // The commit holds the index, which may have a link staged.
            "commit" => committed = true,
            "add" | "rm" => {}
            _ if moved
                || rest
                    .iter()
                    .any(|word| created.iter().any(|name| word.contains(name)))
                || (committed && !unlinked(probe, &["diff-files"])) =>
            {
                return false
            }
            _ => {}
        }
        brings_none(probe, segment, order, &mut tips)
    })
}

/// Programs whose words are never the names of files to open.
const OPENS_NOTHING: &[&str] = &["echo", "false", "printf", "pwd", "sleep", "true"];

/// Whether a step may open a file by name. A filter behind a pipe that names
/// no file (`git merge main | tail -4`) reads only what the pipe carries.
fn opens_files(segment: &CommandSegmentV1) -> bool {
    let Some(program) = segment.executable.as_deref() else {
        return true;
    };
    match program {
        "cd" => return false,
        "git" => return !shows_links_as_text(segment),
        _ => {}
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

/// Whether a Git read prints a link's own text rather than what it names.
/// `git blame --contents F`, `git hash-object F` and `git diff --no-index`
/// open a file by name, so a form not listed here counts as opening one.
fn shows_links_as_text(segment: &CommandSegmentV1) -> bool {
    let Some((verb, options)) = segment.arguments.split_first() else {
        return false;
    };
    let options = options.iter().map(String::as_str);
    !segment.text.contains('<')
        && match verb.as_str() {
            "branch" | "cat-file" | "describe" | "for-each-ref" | "ls-files" | "ls-tree"
            | "merge-base" | "push" | "reflog" | "remote" | "rev-list" | "rev-parse"
            | "shortlog" | "status" | "symbolic-ref" | "worktree" => true,
            // `-F` takes the message from a file.
            "tag" => !options
                .into_iter()
                .any(|option| option.starts_with("-F") || option.starts_with("--fi")),
            // `-O` names a file, and `--no-index` compares files by name. Git
            // takes any unique start of a long option.
            "diff" | "log" | "show" => !options
                .into_iter()
                .any(|option| option.starts_with("-O") || option.starts_with("--no-i")),
            "blame" => options.into_iter().all(|option| {
                !(option.starts_with("--") || option.starts_with("-S"))
                    || matches!(
                        option,
                        "--" | "--porcelain" | "--line-porcelain" | "--date=short"
                    )
            }),
            "grep" => options.into_iter().all(|option| {
                !(option.starts_with("--f")
                    || option.starts_with("--no-i")
                    || (option.starts_with('-')
                        && !option.starts_with("--")
                        && option.contains(['f', 'O'])))
            }),
            _ => false,
        }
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
        // One walk over every operand, as the cherry-pick makes: beside a
        // range, each other operand brings its ancestors along.
        "cherry-pick" => {
            let revisions = merge::revisions(rest);
            let mut selection = vec!["--no-walk"];
            selection.extend(&revisions);
            revisions.iter().all(|revision| settled(revision, order))
                && replayed(probe, &selection, &[])
        }
        "rebase" => rebase::upstream(rest).is_some_and(|upstream| {
            // A conflict leaves any one of the replayed commits checked out.
            let replays = replayed(probe, &["--not", upstream, "--not"], tips);
            replays && checked_out(probe, upstream, tips)
        }),
        "stash" => match rest {
            ["list" | "show", ..] => true,
            ["apply" | "pop", options @ ..] => restored(probe, options, order),
            _ => pushed(probe),
        },
        _ => match super::write_hooks(original) {
            Some(([], _)) => true,
            // A new branch at `HEAD` moves no file.
            Some((_, None)) => true,
            Some((_, Some(target))) => {
                rest.iter().all(|word| settled(word, order))
                    && checked_out(probe, "HEAD", tips)
                    && target
                        .commit(probe)
                        .is_some_and(|commit| checked_out(probe, &commit, tips))
            }
            None => false,
        },
    }
}

/// Whether `revision` names the same commit when its step runs as it does
/// now: an earlier write moves `HEAD`, the heads Git's operations keep and the
/// branch it is on, so a commit counted back from any of them may be another,
/// and a range that one of them ends may hold more commits.
fn settled(revision: &str, order: usize) -> bool {
    let counted = revision.contains(['~', '^', '@']) || revision.contains("..");
    order == 0 || revision == "FETCH_HEAD" || !(counted || revision.contains("HEAD"))
}

/// Whether `commit` holds no link that differs from the working tree.
fn checked_out(probe: &Probe, commit: &str, tips: &mut Vec<String>) -> bool {
    tips.push(commit.to_string());
    unlinked(probe, &["diff-index", commit])
}

/// Whether the working-tree comparison `query` lists no link on its Git side.
fn unlinked(probe: &Probe, query: &[&str]) -> bool {
    let mut arguments = NO_FILTER.to_vec();
    arguments.extend(["--no-pager", query[0]]);
    arguments.extend([
        "--raw",
        "-z",
        "--no-renames",
        "--no-relative",
        "--no-ext-diff",
        "--ignore-submodules=all",
    ]);
    arguments.extend(&query[1..]);
    arguments.push("--");
    probe
        .output(&arguments)
        .is_some_and(|output| !lists_link(&output, 0))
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
    checked_out(probe, "HEAD", &mut Vec::new()) && unlinked(probe, &["diff-files"])
}

/// `git stash apply` or `pop`: the entry's files and, in its third parent,
/// the untracked ones.
fn restored(probe: &Probe, options: &[&str], earlier: usize) -> bool {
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
    // Each earlier pop moves a later entry down into the place named here.
    let last = last.saturating_add(earlier);
    if last >= MAX_STASH_ENTRIES {
        return false;
    }
    let Some(entries) = stash_entries(probe) else {
        return false;
    };
    // `--index` stages what the entry had staged, and a later stash can check
    // that out. The setting does the same; unread, it counts as on.
    let staged = options.contains(&"--index")
        || probe
            .output(&[
                "config",
                "--default=false",
                "--type=bool",
                "--get",
                "stash.index",
            ])
            .is_none_or(|value| value.trim_ascii() != b"false");
    // A name past the end is an entry an earlier step of the chain makes,
    // from the files the reads were proven against.
    entries
        .iter()
        .take(last + 1)
        .all(|(kept, index, untracked)| {
            checked_out(probe, kept, &mut Vec::new())
                && (!staged || checked_out(probe, index, &mut Vec::new()))
                && untracked.as_ref().is_none_or(|untracked| {
                    probe
                        .output(&["ls-tree", "-r", "-z", "--full-tree", untracked])
                        .is_some_and(|output| {
                            !output
                                .split(|byte| *byte == 0)
                                .any(|entry| entry.starts_with(LINK.as_bytes()))
                        })
                })
        })
}

/// The newest stash entries, each with the commits holding its index and its
/// untracked files, or `None` when Git did not answer. Both queries succeed on a
/// repository without a stash, so a failure never reads as an empty one.
fn stash_entries(probe: &Probe) -> Option<Vec<StashEntry>> {
    let exists = probe.output(&["for-each-ref", "--format=%(refname)", "refs/stash"])?;
    if exists.trim_ascii().is_empty() {
        return Some(Vec::new());
    }
    let count = format!("--max-count={MAX_STASH_ENTRIES}");
    let listed = probe.output(&[
        "--no-pager",
        "log",
        "--walk-reflogs",
        "--no-show-signature",
        "--no-color",
        "--no-patch",
        "--format=tformat:%H %P",
        &count,
        "refs/stash",
        "--",
    ])?;
    let entries = std::str::from_utf8(&listed)
        .ok()?
        .lines()
        .map(|line| {
            let mut commits = line.split_whitespace().map(str::to_string);
            // The entry, then its base, its index and its untracked files.
            Some((commits.next()?, commits.nth(1)?, commits.next()))
        })
        .collect::<Option<Vec<_>>>()?;
    (!entries.is_empty()).then_some(entries)
}

/// Whether a raw `-z` diff lists a link on the old (0) or new (1) side. Each
/// record is a header and then one path, which may look like a header itself.
fn lists_link(output: &[u8], side: usize) -> bool {
    let mut fields = output.split(|byte| *byte == 0);
    while let Some(field) = fields.next() {
        let Some(modes) = field.trim_ascii_start().strip_prefix(b":") else {
            continue;
        };
        if modes.split(|byte| *byte == b' ').nth(side) == Some(LINK.as_bytes()) {
            return true;
        }
        fields.next();
    }
    false
}
