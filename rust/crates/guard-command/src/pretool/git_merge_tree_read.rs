//! Closed grammar for a `git merge-tree --write-tree` conflict check.
//!
//! `git merge-tree --write-tree <branch1> <branch2>` runs Git's merge in
//! memory and prints the tree it would produce, with any conflicted paths and
//! messages. It moves no ref, writes no index and touches no working-tree
//! file; the only thing it stores is the merged blobs and trees, which land
//! in the object store as unreferenced objects that `git gc` prunes. Agents
//! run it to ask whether two branches merge cleanly.
//!
//! The merge can start one program: a `merge.<driver>.driver` a
//! `.gitattributes` rule selects. The configuration probe refuses the read
//! when any such driver is configured, so only Git's built-in drivers run.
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
