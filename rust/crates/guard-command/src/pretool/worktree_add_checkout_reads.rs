//! `git worktree add <path> <ref> && cat <path>/README.md`: reading files of
//! the checkout the same command creates.
//!
//! An agent that adds a worktree reads the files it is about to work on right
//! away, by path (`sed -n 1,60p ../feature/src/app.ts`, `grep -rn retry
//! ../feature/docs`) or after entering it (`cd ../feature && cat
//! package.json`). Those files are not there yet when the command is
//! reviewed, so the ordinary read screens, which look at the disk, cannot
//! prove them.
//!
//! Right after the add the checkout holds exactly the tree of the commit the
//! worktree proof read, since that proof rules out hooks and filters that
//! could write anything else. Each operand below the checkout must therefore
//! be a regular file or a directory that commit tracks, reached through
//! tracked directories only: a tracked symbolic link or submodule on the way
//! could lead the read out of that tree. The read is then screened as the
//! same command spelled through the repository's own working tree, where the
//! file sits at the same path, so every option, sensitive-name and program
//! screen a read of the repository takes applies unchanged.
//!
//! A direct path read after a failed add finds no checkout. A relative
//! read after a failed `cd` can instead run in the shell's original
//! directory, so the chain proof permits that `;` fallback only from
//! the repository root whose paths were screened.

use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::path::{Component, Path};
use std::time::Instant;

use super::super::git_worktree::CheckoutEntry;

/// The readers this proof admits. `rg` is absent because `--pre` runs a
/// program of the caller's choosing over every file.
pub(super) fn checkout_reader(segment: &CommandSegmentV1) -> bool {
    segment.pipeline_index == 0
        && matches!(
            segment.executable.as_deref(),
            Some("cat" | "head" | "tail" | "sed" | "grep" | "egrep" | "fgrep" | "wc" | "ls")
        )
}

/// The checkout and the commit it holds, as the chain proof established them.
pub(super) struct Checkout<'a> {
    pub(super) creation: &'a CommandSegmentV1,
    pub(super) destination: &'a Path,
    pub(super) commit: Option<&'a str>,
    /// Whether the chain entered the checkout with `cd` first, so relative
    /// operands name its files.
    pub(super) entered: bool,
}

/// Whether `segment` reads only files of the new checkout the commit tracks,
/// or paths outside it the ordinary screens prove.
pub(super) fn proven_checkout_read(
    model: &CanonicalCommandV1,
    segment: &CommandSegmentV1,
    checkout: &Checkout<'_>,
    context: super::super::PathContext<'_>,
    repository: super::super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> bool {
    if !checkout_reader(segment)
        || segment.path_overridden
        || !segment.wrapper_chain.is_empty()
        || !segment.environment_names.is_empty()
        || segment.arguments.len() > 32
        || segment
            .arguments
            .iter()
            .any(|argument| reaches_further(segment, argument))
    {
        return false;
    }
    let stripped = super::super::segment_proof::without_stderr_merge(segment);
    let segment = stripped.as_ref().unwrap_or(segment);
    // Every word is literal, so each operand is the path the program opens.
    if segment.text.contains([
        '>', '<', '$', '`', '|', '&', ';', '\n', '\r', '*', '?', '[', '{', '~', '\\', '\'', '"',
    ]) {
        return false;
    }
    let Some(commit) = checkout.commit else {
        return false;
    };
    let Some(spec) = super::parse(checkout.creation) else {
        return false;
    };
    let Some(cwd) = context
        .cwd
        .map(Path::new)
        .filter(|cwd| cwd.is_absolute())
        .and_then(|cwd| std::fs::canonicalize(cwd).ok())
    else {
        return false;
    };
    let Some((root, _common)) = repository
        .cwd
        .and_then(|cwd| std::fs::canonicalize(cwd).ok())
        .and_then(|cwd| super::super::worktree_writes::repository_common_directory(&cwd))
    else {
        return false;
    };
    let Some(roles) = word_roles(segment) else {
        return false;
    };
    let entry = |parts: &[&str]| {
        super::super::git_worktree::tracked_checkout_entry(
            checkout.creation.executable.as_deref().unwrap_or("git"),
            &spec.leading,
            commit,
            parts,
            repository,
            deadline,
            execution_environment,
        )
    };
    // Whether the checkout converts any file is one answer for the whole
    // commit, asked at most once however many operands the read names.
    let blob_bytes = std::cell::OnceCell::new();
    let mut through = false;
    let mut rewritten = Vec::with_capacity(segment.arguments.len());
    for (argument, role) in segment.arguments.iter().zip(&roles) {
        // A pattern, script or option value names no file the program
        // opens. It is screened as written, never as a checkout path.
        if *role != Role::Operand {
            rewritten.push(argument.clone());
            continue;
        }
        let parts = match checkout_parts(argument, &cwd, checkout) {
            Placement::Option | Placement::Outside => {
                rewritten.push(argument.clone());
                continue;
            }
            Placement::Refused => return false,
            Placement::Inside(parts) => parts,
        };
        let names: Vec<&str> = parts.iter().map(String::as_str).collect();
        match entry(&names) {
            Some(CheckoutEntry::Plain) => {}
            // After `cd`, a relative word the commit does not track is a
            // pattern or a name with nothing behind it in the checkout. It
            // is screened as written, which keeps a sensitive name reviewed.
            Some(CheckoutEntry::Absent)
                if checkout.entered && !Path::new(argument).is_absolute() =>
            {
                rewritten.push(argument.clone());
                continue;
            }
            _ => return false,
        }
        // The screens read the working-tree copy, so it must hold the bytes
        // the checkout will. `ls` prints names only, which the tree proof
        // already fixed.
        if segment.executable.as_deref() != Some("ls")
            && !super::super::git_worktree::checkout_matches_working_tree(
                checkout.creation.executable.as_deref().unwrap_or("git"),
                &spec.leading,
                commit,
                &names,
                &root,
                repository,
                deadline,
                execution_environment,
            )
        {
            return false;
        }
        if segment.executable.as_deref() != Some("ls")
            && !*blob_bytes.get_or_init(|| {
                super::super::git_worktree::checkout_writes_blob_bytes(
                    checkout.creation.executable.as_deref().unwrap_or("git"),
                    &spec.leading,
                    commit,
                    repository,
                    deadline,
                    execution_environment,
                )
            })
        {
            return false;
        }
        let path = spelled(
            names
                .iter()
                .fold(root.clone(), |path, name| path.join(name)),
        );
        let Some(path) = path.to_str() else {
            return false;
        };
        through = true;
        rewritten.push(path.to_owned());
    }
    // `ls` alone after the `cd` lists the checkout root.
    if !through
        && checkout.entered
        && segment.executable.as_deref() == Some("ls")
        && segment
            .arguments
            .iter()
            .all(|argument| argument.starts_with('-'))
        && entry(&[]) == Some(CheckoutEntry::Plain)
    {
        let path = spelled(root.clone());
        let Some(path) = path.to_str() else {
            return false;
        };
        through = true;
        rewritten.push(path.to_owned());
    }
    through && screened_as_rewritten(model, segment, &rewritten, context)
}

/// An option that makes the program leave the files the operand screen
/// proves: `grep -R` follows every link below a directory, which the tree
/// proof does not walk, and `sed -i` rewrites the file it reads.
fn reaches_further(segment: &CommandSegmentV1, argument: &str) -> bool {
    let short = argument
        .strip_prefix('-')
        .filter(|flags| !flags.starts_with('-'));
    match segment.executable.as_deref() {
        Some("grep" | "egrep" | "fgrep") => {
            argument.starts_with("--dereference") || short.is_some_and(|flags| flags.contains('R'))
        }
        Some("sed") => {
            argument.starts_with("--in-place")
                || short.is_some_and(|flags| flags.contains(['i', 'I']))
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Flag,
    /// An option's value, or the pattern or script a `grep` or `sed`
    /// takes before its files.
    Value,
    Operand,
}

/// The role of every word. `None` refuses a word whose role is unclear, or
/// an option that reads a file of patterns, a script or a file list.
fn word_roles(segment: &CommandSegmentV1) -> Option<Vec<Role>> {
    let (short_values, long_values, refused): (&str, &[&str], &[&str]) =
        match segment.executable.as_deref()? {
            "grep" | "egrep" | "fgrep" => (
                "ABCDdem",
                &[
                    "after-context",
                    "before-context",
                    "binary-files",
                    "context",
                    "devices",
                    "directories",
                    "exclude",
                    "exclude-dir",
                    "group-separator",
                    "include",
                    "label",
                    "max-count",
                    "regexp",
                ],
                &["file", "exclude-from"],
            ),
            "sed" => ("el", &["expression", "line-length"], &["file"]),
            "head" | "tail" => (
                "cns",
                &[
                    "bytes",
                    "lines",
                    "max-unchanged-stats",
                    "pid",
                    "sleep-interval",
                ],
                &[],
            ),
            "ls" => (
                "ITw",
                &[
                    "block-size",
                    "format",
                    "hide",
                    "ignore",
                    "indicator-style",
                    "quoting-style",
                    "sort",
                    "tabsize",
                    "time",
                    "time-style",
                    "width",
                ],
                &[],
            ),
            "wc" => ("", &[], &["files0-from"]),
            "cat" => ("", &[], &[]),
            _ => return None,
        };
    let pattern_first = matches!(
        segment.executable.as_deref(),
        Some("grep" | "egrep" | "fgrep" | "sed")
    );
    let mut roles = Vec::with_capacity(segment.arguments.len());
    let mut expression_given = false;
    let mut takes_value = false;
    let mut options_end = false;
    for argument in &segment.arguments {
        if takes_value {
            roles.push(Role::Value);
            takes_value = false;
            continue;
        }
        if options_end || argument == "-" || !argument.starts_with('-') {
            roles.push(Role::Operand);
            continue;
        }
        roles.push(Role::Flag);
        if argument == "--" {
            options_end = true;
        } else if let Some(long) = argument.strip_prefix("--") {
            let (name, attached) = long
                .split_once('=')
                .map_or((long, false), |(name, _)| (name, true));
            // Getopt accepts any unambiguous prefix of a long option.
            let exact = |names: &[&str]| names.contains(&name);
            let prefix = |names: &[&str]| names.iter().any(|known| known.starts_with(name));
            // An exact value option wins over a refused one it begins,
            // so `--exclude` is not read as `--exclude-from`.
            if name.is_empty() || exact(refused) {
                return None;
            }
            if exact(long_values) {
                takes_value = !attached;
            } else if prefix(refused) || prefix(long_values) {
                return None;
            }
            expression_given |= matches!(name, "regexp" | "expression");
        } else {
            let flags = &argument[1..];
            for (index, flag) in flags.char_indices() {
                // `grep -f` and `sed -f` read a file of patterns or commands.
                if flag == 'f' && pattern_first {
                    return None;
                }
                if short_values.contains(flag) {
                    expression_given |= flag == 'e';
                    takes_value = index + flag.len_utf8() == flags.len();
                    break;
                }
            }
        }
    }
    if takes_value {
        return None;
    }
    // Without `-e`, the first word that is no option is the pattern or the
    // script, even when it spells a tracked file.
    if pattern_first && !expression_given {
        let first = roles.iter().position(|role| *role == Role::Operand)?;
        roles[first] = Role::Value;
    }
    Some(roles)
}

enum Placement {
    Option,
    Outside,
    Inside(Vec<String>),
    Refused,
}

/// The path a screen reads in place of the checkout path: the drive spelling
/// of a Windows verbatim path (`\\?\C:\...` becomes `C:\...`), the form an
/// agent writes. The listing screen refuses `?` as a wildcard. Elsewhere
/// the path is unchanged.
fn spelled(path: std::path::PathBuf) -> std::path::PathBuf {
    crate::runtime_read_paths::strip_verbatim_prefix(path)
}

/// Where `argument` points: an option, a path outside the checkout, or the
/// names below the checkout root it reaches.
fn checkout_parts(argument: &str, cwd: &Path, checkout: &Checkout<'_>) -> Placement {
    // `word_roles` already set options apart, so a word here that starts
    // with `-` is a file name after `--`. A lone `-` is standard input.
    if argument == "-" {
        return Placement::Option;
    }
    let absolute = Path::new(argument).is_absolute();
    if checkout.entered && !absolute {
        return relative_names(argument).map_or(Placement::Refused, Placement::Inside);
    }
    let Some(resolved) = super::links::resolved_spelling(argument, cwd) else {
        // A word that is no path, such as a `grep` pattern, reads nothing.
        return if absolute || argument.contains('/') {
            Placement::Refused
        } else {
            Placement::Outside
        };
    };
    match resolved.strip_prefix(checkout.destination) {
        Ok(relative) => relative_names(relative.to_str().unwrap_or("\0"))
            .map_or(Placement::Refused, Placement::Inside),
        Err(_) => Placement::Outside,
    }
}

/// The plain names of a relative path, `.` dropped. A parent step or a name
/// no screen could spell refuses the operand.
fn relative_names(relative: &str) -> Option<Vec<String>> {
    if relative.ends_with('/') && relative.len() > 1 {
        return relative_names(relative.trim_end_matches('/'));
    }
    Path::new(relative)
        .components()
        .filter(|component| *component != Component::CurDir)
        .map(|component| match component {
            Component::Normal(part) => part
                .to_str()
                .filter(|part| part.is_ascii() && !part.is_empty())
                .map(str::to_owned),
            _ => None,
        })
        .collect()
}

/// The read, spelled through the repository's working tree, passes the
/// screens a read there takes.
fn screened_as_rewritten(
    model: &CanonicalCommandV1,
    segment: &CommandSegmentV1,
    rewritten: &[String],
    context: super::super::PathContext<'_>,
) -> bool {
    let mut copy = segment.clone();
    let mut words = vec![segment.executable.clone().unwrap_or_default()];
    words.extend(rewritten.iter().cloned());
    copy.text = words.join(" ");
    copy.tokens = words;
    copy.arguments = rewritten.to_vec();
    super::super::segment_proof::exact_safe_segment_with_context(model, &copy, false, context)
}

#[cfg(test)]
#[path = "worktree_add_checkout_reads_tests.rs"]
mod tests;
