//! `git merge` of one revision and `git cherry-pick` of named commits: how an
//! agent brings a branch up to date with `origin/main`, merges a fetched
//! `FETCH_HEAD` or carries a fix across. Both refuse to start when the
//! change would overwrite uncommitted work, and `ORIG_HEAD` and the reflog
//! still reach the commit they move from, so like the other local writes
//! they keep every change reachable. Beyond those writes they can start a
//! merge driver, a strategy named by configuration, a signature check or an
//! editor, so the configuration must name none of them (`merge_inert` in the
//! pull proof) and no hook either can run may be installed. A strategy
//! option, `--edit`, signing, `--abort`/`--continue` and every other option
//! keep the review.

use super::super::git_remote_config::GitConfig;
use super::super::git_session_probe::Probe;

/// The hooks a merge or cherry-pick runs.
pub(super) const HOOKS: &[&str] = super::super::git_remote_ops::pull::MERGE_HOOKS;

/// `git merge [options] <revision>`, with one revision so Git picks no
/// octopus strategy.
pub(super) fn merge(rest: &[&str]) -> bool {
    let mut revisions = 0;
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        match *word {
            "--no-edit"
            | "--ff"
            | "--no-ff"
            | "--ff-only"
            | "-q"
            | "--quiet"
            | "--stat"
            | "-n"
            | "--no-stat"
            | "--log"
            | "--no-log"
            | "--no-verify"
            | "--no-gpg-sign"
            | "--no-progress"
            | "--progress"
            | "-v"
            | "--verbose"
            | "--commit"
            | "--no-commit"
            | "--no-squash"
            | "--no-autostash"
            | "--no-verify-signatures" => {}
            "-m" | "--message" => {
                if words.next().is_none() {
                    return false;
                }
            }
            value if value.starts_with("--message=") => {}
            value if revision(value) => revisions += 1,
            _ => return false,
        }
    }
    revisions == 1
}

/// `git cherry-pick [options] <commit>...`, committing each pick without
/// opening an editor.
pub(super) fn cherry_pick(rest: &[&str]) -> bool {
    let mut commits = 0;
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        match *word {
            "-x"
            | "--ff"
            | "-s"
            | "--signoff"
            | "--allow-empty"
            | "--keep-redundant-commits"
            | "--no-gpg-sign"
            | "-n"
            | "--no-commit" => {}
            "-m" | "--mainline" => {
                if words
                    .next()
                    .is_none_or(|parent| parent.parse::<u8>().is_err())
                {
                    return false;
                }
            }
            value if revision(value) => commits += 1,
            _ => return false,
        }
    }
    commits > 0
}

/// The revisions a proven merge or cherry-pick names.
pub(super) fn revisions<'words>(rest: &[&'words str]) -> Vec<&'words str> {
    let mut named = Vec::new();
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        match *word {
            "-m" | "--message" | "--mainline" => {
                words.next();
            }
            value if value.starts_with('-') => {}
            value => named.push(value),
        }
    }
    named
}

/// A revision spelled as a branch, remote-tracking ref, `FETCH_HEAD`, commit
/// id or range: never an option.
fn revision(word: &str) -> bool {
    !word.is_empty()
        && word.len() <= 200
        && !word.starts_with('-')
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '~' | '^'))
}

/// Whether any merge or cherry-pick among `writes` commits its result, and so
/// signs it when the configuration asks for signed commits.
pub(super) fn commits(
    model: &crate::CanonicalCommandV1,
    writes: &[(usize, &'static [&'static str])],
) -> bool {
    writes.iter().any(|(index, hooks)| {
        *hooks == HOOKS && !writes_no_commit(&model.segments[*index].arguments)
    })
}

/// Whether these arguments, `merge` and the words after it, write no merge
/// commit: `--no-commit` stops before it, and `--ff-only` moves the branch or
/// refuses. Git reads the last of each group of options.
fn writes_no_commit(arguments: &[String]) -> bool {
    let Some((verb, rest)) = arguments.split_first() else {
        return false;
    };
    let (mut stops, mut forwards) = (false, false);
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "-m" | "--message" => {
                words.next();
            }
            "--no-commit" => stops = true,
            "--commit" => stops = false,
            "--ff-only" => forwards = true,
            "--ff" | "--no-ff" => forwards = false,
            _ => {}
        }
    }
    verb == "merge" && (stops || forwards)
}

/// Whether the configuration lets a merge or cherry-pick start no program
/// beyond what the local write proof already refuses. `commits` is false
/// when every one of them stops before writing a commit, so none is signed.
pub(super) fn inert(
    effective: &GitConfig,
    repository: &GitConfig,
    probe: &Probe,
    commits: bool,
) -> bool {
    use super::super::git_remote_ops::pull;
    probe.finds_the_system_true(effective)
        && if commits {
            pull::merge_inert(effective, repository)
        } else {
            pull::uncommitted_merge_inert(effective, repository)
        }
}

#[cfg(test)]
mod tests {
    use super::{cherry_pick, merge, writes_no_commit};

    #[test]
    fn merge_takes_one_revision_and_no_program_choosing_option() {
        let allowed: &[&[&str]] = &[
            &["origin/main", "--no-edit"],
            &["FETCH_HEAD", "--no-edit"],
            &["origin/main"],
            &["--no-ff", "-m", "Merge main", "feat/x"],
            &["--ff-only", "-q", "36b51d1428"],
            &["--no-commit", "--no-ff", "origin/main"],
            &["--no-squash", "--commit", "-v", "origin/main"],
        ];
        for rest in allowed {
            assert!(merge(rest), "{rest:?}");
        }
        let reviewed: &[&[&str]] = &[
            &[],
            &["origin/main", "feat/x"],
            &["-s", "custom", "origin/main"],
            &["--strategy=custom", "origin/main"],
            &["-X", "theirs", "origin/main"],
            &["--edit", "origin/main"],
            &["-S", "origin/main"],
            &["--gpg-sign", "origin/main"],
            &["--abort"],
            &["--continue"],
            &["--squash", "origin/main"],
            &["--autostash", "origin/main"],
            &["-m"],
            &["origin/main@{1}"],
            &["$(id)"],
        ];
        for rest in reviewed {
            assert!(!merge(rest), "{rest:?}");
        }
    }

    #[test]
    fn only_a_last_no_commit_or_ff_only_option_writes_no_commit() {
        let stops = |line: &str| {
            let words: Vec<String> = line.split(' ').map(str::to_owned).collect();
            writes_no_commit(&words)
        };
        assert!(stops("merge --no-commit --no-ff origin/main"));
        assert!(stops("merge --commit origin/main --no-commit"));
        assert!(stops("merge --ff-only origin/main"));
        assert!(stops("merge --no-ff --ff-only origin/main"));
        for line in [
            "merge origin/main",
            "merge --no-commit --commit origin/main",
            "merge -m --no-commit origin/main",
            "merge --ff-only --no-ff origin/main",
            "merge --ff-only --ff origin/main",
            "cherry-pick --no-commit 36b51d1428",
        ] {
            assert!(!stops(line), "{line}");
        }
    }

    #[test]
    fn cherry_pick_names_commits_without_an_editor_or_strategy() {
        let allowed: &[&[&str]] = &[
            &["36b51d1428"],
            &["36b51d1428", "300395d837", "64b5fdf03e"],
            &["-x", "main~2..main"],
            &["-m", "1", "36b51d1428"],
        ];
        for rest in allowed {
            assert!(cherry_pick(rest), "{rest:?}");
        }
        let reviewed: &[&[&str]] = &[
            &[],
            &["-e", "36b51d1428"],
            &["--edit", "36b51d1428"],
            &["--strategy=custom", "36b51d1428"],
            &["-X", "theirs", "36b51d1428"],
            &["--continue"],
            &["--abort"],
            &["--quit"],
            &["--skip"],
            &["-S", "36b51d1428"],
            &["-m", "x", "36b51d1428"],
            &["--stdin"],
        ];
        for rest in reviewed {
            assert!(!cherry_pick(rest), "{rest:?}");
        }
    }
}
