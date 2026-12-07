//! Closed grammar for a `git merge-tree --write-tree` conflict check.
//!
//! `git merge-tree --write-tree <branch1> <branch2>` runs Git's merge in
//! memory and prints the tree it would produce, with any conflicted paths and
//! messages. It moves no ref, writes no index and touches no working-tree
//! file; the only thing it stores is the merged blobs and trees, which land
//! in the object store as unreferenced objects that `git gc` prunes. Agents
//! run it to ask whether two branches merge cleanly.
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
/// proven `--write-tree` conflict check of two commits.
pub(crate) fn read_form(arguments: &[String]) -> bool {
    let mut write_tree = false;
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
            "--" => operands_only = true,
            "--write-tree" => write_tree = true,
            "--name-only"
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
    }
    write_tree && operands == 2
}

/// Whether the repository `base` points at has no submodule a merge could
/// open: its index records no gitlink and Git keeps no submodule repository
/// under `modules/` in the Git directory. A merge of two commits that both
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
        Ok(_) => Some(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(true),
        Err(_) => None,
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
        ] {
            assert!(read_form(&words(line)), "{line}");
        }
    }

    #[test]
    fn other_forms_are_outside_the_grammar() {
        for line in [
            "HEAD origin/main",
            "base HEAD origin/main",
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
