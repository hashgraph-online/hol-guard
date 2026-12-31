//! Closed grammar for a `git merge-tree` conflict check.
//!
//! `git merge-tree --write-tree <branch1> <branch2>` runs Git's merge in
//! memory and prints the tree it would produce, with any conflicted paths and
//! messages. It moves no ref, writes no index and touches no working-tree
//! file; the only thing it stores is the merged blobs and trees, which land
//! in the object store as unreferenced objects that `git gc` prunes. Agents
//! run it to ask whether two branches merge cleanly. Git runs the same check
//! for two commits without the option. The older form names the base first,
//! `git merge-tree <base> <branch1> <branch2>`, takes no other option and
//! prints the merge as a diff; it stores nothing at all.
//!
//! The merge can start a program in two ways: a `merge.<driver>.driver` a
//! `.gitattributes` rule selects, and, with `merge.renormalize` enabled, the
//! `filter.<name>` programs each merged blob passes through. The
//! configuration probe refuses the read when any driver is configured or
//! renormalization is on, so only Git's built-in drivers run and no filter
//! (such as the Git LFS filter most machines define) starts. A gitlink both sides
//! changed makes Git open that submodule's repository, under configuration
//! the probe never read, so a repository with submodules keeps its review.
//! `--stdin` reads its operands from a pipe this proof never sees, and a
//! strategy option (`-X`) is outside the grammar too, as is every option it
//! does not name.

/// Whether `arguments`, the tokens after the `merge-tree` subcommand, are a
/// proven conflict check of two commits.
pub(crate) fn read_form(arguments: &[String]) -> bool {
    let mut trivial = false;
    let mut optioned = false;
    let mut operands = 0;
    let mut operands_only = false;
    let mut index = 0;
    while let Some(argument) = arguments.get(index) {
        index += 1;
        if operands_only || !argument.starts_with('-') {
            if !commit_name(argument) {
                return false;
            }
            operands += 1;
            continue;
        }
        match argument.as_str() {
            "--" => {
                operands_only = true;
                continue;
            }
            "--trivial-merge" => {
                trivial = true;
                continue;
            }
            "--write-tree"
            | "--name-only"
            | "--no-messages"
            | "--messages"
            | "-z"
            | "--quiet"
            | "--allow-unrelated-histories"
            | "--no-allow-unrelated-histories" => {}
            "--merge-base" => {
                let Some(base) = arguments.get(index) else {
                    return false;
                };
                if !commit_name(base) {
                    return false;
                }
                index += 1;
            }
            value => {
                let Some(base) = value.strip_prefix("--merge-base=") else {
                    return false;
                };
                if !commit_name(base) {
                    return false;
                }
            }
        }
        optioned = true;
    }
    match operands {
        2 => !trivial,
        // `optioned` covers `--write-tree`, which takes two commits only.
        3 => !optioned,
        _ => false,
    }
}

/// Whether the repository `base` points at has no submodule a merge could
/// open: its index records no gitlink, Git keeps no submodule repository
/// under `modules/` in the Git directory, and the merge itself changes no
/// gitlink. A merge of two commits that both
/// changed a gitlink looks for a merge of the submodule commits inside that
/// submodule's repository, under its own configuration, which can name a
/// promisor remote the merge would fetch from.
pub(crate) fn submodules_absent(
    base: &std::process::Command,
    arguments: &[String],
    deadline: std::time::Instant,
) -> Option<bool> {
    if !super::git_probe::submodules_are_inert(base, arguments, deadline)? {
        return Some(false);
    }
    let mut lookup = super::git_probe::copy_command(base)?;
    lookup.args([
        "--no-pager",
        "rev-parse",
        "--path-format=absolute",
        "--git-path",
        "modules",
    ]);
    let (status, bytes) = super::git_probe::output(&mut lookup, deadline, 4096)?;
    if !status.success() {
        return None;
    }
    let text = String::from_utf8(bytes).ok()?;
    let modules = std::path::Path::new(text.trim_end_matches(['\n', '\r']));
    if !modules.is_absolute() {
        return None;
    }
    match std::fs::symlink_metadata(modules) {
        Ok(_) => return Some(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    operands_change_no_gitlink(base, arguments.get(1..)?, deadline)
}

/// Whether the merge the arguments name cannot meet a gitlink. Git merges a
/// submodule only when both sides changed its gitlink since the merge base,
/// so it is enough that the first operand's changes since that base touch no
/// entry of mode `160000`, whatever the current index holds. The base is the
/// explicit `--merge-base`, or the single merge base Git finds; with several
/// bases Git first merges the bases themselves, so the check is refused.
fn operands_change_no_gitlink(
    base: &std::process::Command,
    arguments: &[String],
    deadline: std::time::Instant,
) -> Option<bool> {
    let (operands, explicit, unrelated) = operands(arguments)?;
    let merge_base = match explicit {
        Some(commit) => commit.to_owned(),
        None => {
            let mut lookup = super::git_probe::copy_command(base)?;
            lookup.args([
                "--no-pager",
                "merge-base",
                "--all",
                operands[0],
                operands[1],
            ]);
            let (status, bytes) = super::git_probe::output(&mut lookup, deadline, 4096)?;
            // An operand Git cannot resolve (128), or two histories without
            // a common commit that the check does not allow to merge (1),
            // stop `merge-tree` before it merges anything.
            match status.code() {
                Some(0) => {}
                Some(128) => return Some(true),
                Some(1) => return Some(!unrelated),
                _ => return Some(false),
            }
            let text = String::from_utf8(bytes).ok()?;
            let mut bases = text.lines().filter(|line| !line.is_empty());
            let (Some(single), None) = (bases.next(), bases.next()) else {
                return Some(false);
            };
            single.to_owned()
        }
    };
    let mut changes = super::git_probe::copy_command(base)?;
    changes.args([
        "--no-pager",
        "diff-tree",
        "-r",
        "--raw",
        "--no-renames",
        // A `submodule.<name>.ignore` setting would hide a changed gitlink.
        "--ignore-submodules=none",
        &merge_base,
        operands[0],
        // Both words are revisions, even where a path of the same name exists.
        "--",
    ]);
    let (status, bytes) = super::git_probe::output(&mut changes, deadline, 1 << 20)?;
    // A base or operand that names no commit stops `merge-tree` before it
    // merges anything; any other failure leaves the changes unread.
    if !status.success() {
        for revision in [merge_base.as_str(), operands[0]] {
            if !names_commit(base, revision, deadline)? {
                return Some(true);
            }
        }
        return None;
    }
    let text = String::from_utf8(bytes).ok()?;
    Some(!text.lines().any(|line| {
        let mut modes = line.trim_start_matches(':').split(' ');
        modes.next() == Some("160000") || modes.next() == Some("160000")
    }))
}

/// Whether `revision` resolves to a commit. `rev-parse --verify` reads a
/// revision only, never a path of the same name.
fn names_commit(
    base: &std::process::Command,
    revision: &str,
    deadline: std::time::Instant,
) -> Option<bool> {
    let mut lookup = super::git_probe::copy_command(base)?;
    lookup.args([
        "--no-pager",
        "rev-parse",
        "--verify",
        "--quiet",
        "--end-of-options",
        &format!("{revision}^{{commit}}"),
    ]);
    let (status, _) = super::git_probe::output(&mut lookup, deadline, 4096)?;
    match status.code() {
        Some(0) => Some(true),
        Some(1) | Some(128) => Some(false),
        _ => None,
    }
}

/// The two commit operands, the explicit `--merge-base` and whether
/// unrelated histories may merge, for a check [`read_form`] accepted.
fn operands(arguments: &[String]) -> Option<([&str; 2], Option<&str>, bool)> {
    let mut found = Vec::with_capacity(2);
    let mut merge_base = None;
    let mut unrelated = false;
    let mut operands_only = false;
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        if operands_only || !word.starts_with('-') {
            found.push(word.as_str());
        } else if word == "--" {
            operands_only = true;
        } else if word == "--allow-unrelated-histories" {
            unrelated = true;
        } else if word == "--no-allow-unrelated-histories" {
            unrelated = false;
        } else if word == "--merge-base" {
            merge_base = Some(words.next()?.as_str());
        } else if let Some(value) = word.strip_prefix("--merge-base=") {
            merge_base = Some(value);
        }
    }
    match found.as_slice() {
        [first, second] => Some(([*first, *second], merge_base, unrelated)),
        [base, first, second] => Some(([*first, *second], Some(*base), unrelated)),
        _ => None,
    }
}

/// A commit name a merge operand can carry: a ref, an object name or a
/// revision expression. A word that starts like an option is refused.
fn commit_name(word: &str) -> bool {
    !word.is_empty() && !word.starts_with('-')
}

#[cfg(test)]
mod tests {
    use super::read_form;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn write_tree_checks_of_two_commits_are_reads() {
        for line in [
            "--write-tree HEAD origin/main",
            "--write-tree --name-only HEAD origin/main",
            "--write-tree origin/main HEAD",
            "--write-tree --no-messages -z feature/x main",
            "--write-tree --merge-base=abc123 HEAD topic",
            "--write-tree --merge-base abc123 HEAD topic",
            "--write-tree --quiet HEAD main",
            "--write-tree -- HEAD main",
            "HEAD origin/main",
            "--name-only HEAD origin/main",
            "main~3 HEAD origin/main",
            "--trivial-merge main~3 HEAD origin/main",
        ] {
            assert!(read_form(&words(line)), "{line}");
        }
    }

    #[test]
    fn other_forms_are_outside_the_grammar() {
        for line in [
            "HEAD",
            "a b c d",
            "--name-only a b c",
            "--write-tree --trivial-merge a b c",
            "--trivial-merge -X ours a b c",
            "--write-tree HEAD",
            "--write-tree a b c",
            "--write-tree --stdin",
            "--write-tree -X ours HEAD main",
            "--write-tree --strategy-option=theirs HEAD main",
            "--write-tree --merge-base",
            "--write-tree --merge-base=-x HEAD main",
            "--write-tree --trivial-merge HEAD main",
        ] {
            assert!(!read_form(&words(line)), "{line}");
        }
    }
}
