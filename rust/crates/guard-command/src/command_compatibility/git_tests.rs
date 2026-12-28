use super::*;

fn observations(command: &str) -> CompatibilityObservations {
    let model = crate::parse_command(
        &serde_json::from_value(serde_json::json!({"command": command})).unwrap(),
    )
    .unwrap();
    let mut result = CompatibilityObservations::default();
    let context = crate::pretool::PathContext::default();
    let routes = Routes::unmoved(context);
    observe_routed(&model.segments[0], 0, &mut result, &routes, context);
    result
}

fn observations_in(command: &str, cwd: &std::path::Path) -> CompatibilityObservations {
    let model = crate::parse_command(
        &serde_json::from_value(serde_json::json!({"command": command})).unwrap(),
    )
    .unwrap();
    let mut result = CompatibilityObservations::default();
    let cwd = cwd.to_string_lossy().into_owned();
    let context = crate::pretool::PathContext {
        cwd: Some(cwd.as_str()),
        ..crate::pretool::PathContext::default()
    };
    let routes = Routes::unmoved(context);
    observe_routed(&model.segments[0], 0, &mut result, &routes, context);
    result
}

/// `git diff --cached web/package.json` is the same staged read as
/// `git diff --cached -- web/package.json`, which the diff proof already
/// admits. Narrowing it to a file that is already there must not raise the
/// index owner, while an operand that names a branch or writes a file still
/// does.
#[test]
fn present_pathspec_operands_do_not_raise_the_index_owner() {
    let worktree = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(worktree.path().join("web")).unwrap();
    std::fs::write(worktree.path().join("web/package.json"), "{}").unwrap();
    std::fs::write(worktree.path().join("test_calc.py"), "").unwrap();
    std::fs::create_dir_all(worktree.path().join("docs")).unwrap();

    let owns_index = |command: &str| {
        observations_in(command, worktree.path())
            .rule_matches
            .iter()
            .any(|item| item.rule_id == "command.git.index-inspection")
    };
    for command in [
        "git diff --cached web/package.json",
        "git diff --staged test_calc.py web/package.json",
        "git diff --cached docs",
        "git diff --cached .",
        "git diff --cached --stat web/package.json",
        "git diff --cached ':!web/package.json'",
        // A search filter only chooses which staged files are reported.
        "git diff --cached -G'status|note' --stat",
        "git diff --cached -S 'release note' --name-only web/package.json",
        "git diff --cached -Gnote --pickaxe-all --stat -- docs",
    ] {
        assert!(!owns_index(command), "{command}");
    }
    for command in [
        // A branch is not a file in the worktree, so git reads it as a
        // revision and the staged read proof does not cover it.
        "git diff --cached origin/main",
        "git diff --cached ../service-api",
        "git diff --cached missing/report.json",
        "git diff --cached --output=/tmp/staged.diff web/package.json",
        "git diff --cached web/package.json --ext-diff",
        "git diff --cached --stat -G",
        "git diff --cached -Gnote origin/main",
        "git diff --cached -Snote --output=/tmp/staged.diff",
    ] {
        assert!(owns_index(command), "{command}");
    }
}

#[test]
fn a_routed_staged_read_proves_its_operands_where_git_enters() {
    let worktree = tempfile::tempdir().unwrap();
    // A `-C` route is only admitted into a checkout, so the working directory
    // has to look like one.
    std::fs::create_dir_all(worktree.path().join(".git")).unwrap();
    std::fs::create_dir_all(worktree.path().join("web")).unwrap();
    std::fs::write(worktree.path().join("web/report.json"), "{}").unwrap();
    std::fs::create_dir_all(worktree.path().join("release")).unwrap();

    let owns_index = |command: &str| {
        observations_in(command, worktree.path())
            .rule_matches
            .iter()
            .any(|item| item.rule_id == "command.git.index-inspection")
    };
    // `report.json` is in the directory git enters, so the route reads the
    // index it proved.
    assert!(!owns_index("git -C web diff --cached report.json"));
    // `release` is only beside the shell's own working directory. In `web` git
    // reads it as a revision and diffs the index against it.
    assert!(owns_index("git -C web diff --cached release"));
}

#[test]
fn fixed_read_only_inspections_do_not_invent_unrelated_git_owners() {
    for command in [
        "git rev-parse --show-toplevel",
        "git rev-parse --git-dir",
        "git rev-parse --abbrev-ref HEAD",
        "git merge-base HEAD origin/main",
        "git show-ref --verify refs/heads/main",
        "git for-each-ref '--format=%(refname)' refs/heads",
        "git rev-list --count HEAD",
        "git ls-tree -r HEAD",
        "git ls-tree HEAD --name-only src/",
        "git cat-file -p HEAD:README.md",
        "git cat-file -t HEAD",
        "git cat-file blob HEAD:README.md",
        "git symbolic-ref --short HEAD",
        "git symbolic-ref -q --short HEAD",
        "git symbolic-ref --no-recurse HEAD",
        "git name-rev --name-only HEAD",
        "git name-rev --all",
        "git show-branch",
        "git show-branch --reflog main",
        "git check-ref-format --branch main",
        "git check-ref-format refs/heads/release",
        "git var GIT_COMMITTER_IDENT",
        "git var -l",
        "git patch-id --stable",
        "git stripspace --strip-comments",
        "git check-mailmap 'Name <name@example.test>'",
        "git check-mailmap --stdin",
        "git interpret-trailers --parse",
        "git interpret-trailers --only-input --only-trailers --unfold",
        "git config --get remote.origin.url",
        "git config --global --get user.email",
        "git config --list --show-origin",
        "git apply --check workspace/patches/change.patch",
        "git apply --check -p1 workspace/patches/change.patch",
        "git apply --check --stat --summary change.patch",
        "git apply --check -- patches/one.diff patches/two.diff",
    ] {
        assert!(observations(command).rule_matches.is_empty(), "{command}");
    }
}

#[test]
fn bounded_cached_diffs_leave_the_index_owner_to_the_read_proof() {
    let owns_index = |command: &str| {
        observations(command)
            .rule_matches
            .iter()
            .any(|item| item.rule_id == "command.git.index-inspection")
    };
    for command in [
        "git diff --cached",
        "git diff --staged",
        "git diff --cached --check",
        "git diff --cached --numstat",
        "git diff --cached --quiet",
        "git diff --cached --stat",
        "git diff --staged --name-only",
        "git diff --cached --name-status HEAD",
        "git diff --cached -U3 -- src/main.rs",
        "git diff --no-ext-diff --cached --quiet",
    ] {
        assert!(!owns_index(command), "{command}");
    }
    for command in [
        "git diff --staged --output=patch",
        "git diff --cached -o patch",
        "git diff --cached --ext-diff",
        "git diff --cached --textconv",
        "git diff --cached origin/main",
        "git diff --cached src/main.rs",
        "git -c diff.external=payload diff --cached",
    ] {
        assert!(owns_index(command), "{command}");
    }
}

#[test]
fn plain_init_in_the_current_directory_claims_no_owner() {
    for command in [
        "git init",
        "git init .",
        "git init -q",
        "git init -b main",
        "git init --initial-branch=main --quiet",
    ] {
        assert!(observations(command).rule_matches.is_empty(), "{command}");
    }
    for command in [
        "git init --template=/tmp/hooks",
        "git init --separate-git-dir=/tmp/x",
        "git init ../elsewhere",
        "git init --bare",
        "git init -b ../main",
        "git -c init.templateDir=/tmp/hooks init",
        "git -C sub init",
    ] {
        let result = observations(command);
        assert!(!result.rule_matches.is_empty(), "{command}");
        assert!(
            result.rule_matches.iter().all(|item| item.uncertainty),
            "{command}"
        );
    }
}

#[test]
fn inspection_exemption_does_not_cover_execution_routing_or_mutation() {
    for command in [
        "git -C workspace status",
        "git -c alias.apply=payload apply --check change.patch",
        "git -c core.pager=payload rev-parse HEAD",
        "git config user.name payload",
        "git config --unset user.name",
        "git config --file /home/user/.aws/credentials --list",
        "git config --get --file other.cfg key",
        "git symbolic-ref HEAD refs/heads/other",
        "git symbolic-ref -d refs/heads/other",
        "git symbolic-ref -m rebase HEAD refs/heads/other",
        "git -c core.pager=payload name-rev --all",
        "git -c core.pager=payload show-branch",
        "git -c core.pager=payload check-ref-format --branch main",
        "git -c core.pager=payload var -l",
        "git check-mailmap --mailmap-file /home/user/.ssh/config contact",
        "git check-mailmap --mailmap-blob HEAD:other contact",
        "git interpret-trailers --in-place message.txt",
        "git interpret-trailers message.txt",
        "git interpret-trailers --trailer",
        // Without `--only-input`, Git applies the repository's
        // `trailer.*` configuration, and a `trailer.<token>.command`
        // there runs its program on every invocation.
        "git interpret-trailers --trailer 'Fixes: #1' --where after",
        "git interpret-trailers --only-trailers --unfold",
        "git cat-file --textconv HEAD:file",
        "git cat-file --filters HEAD:file",
        "git cat-file --path=file blob HEAD",
        "git cat-file --batch-check",
        "git -c core.pager=payload cat-file -p HEAD",
        "git apply change.patch",
        "git apply --check --unsafe-paths change.patch",
        "git apply --check ../change.patch",
        "git apply --check -",
        "git apply --check --whitespace=fix change.patch",
        "git apply --check --index change.patch",
    ] {
        let result = observations(command);
        assert!(!result.rule_matches.is_empty(), "{command}");
        assert!(
            result.rule_matches.iter().all(|item| item.uncertainty),
            "{command}"
        );
    }
}

/// The ref readings a routed form reaches. `inspection_arguments` is the list
/// the pretool read proofs consult, so a verb recognised only by
/// `read_only_plumbing` loses its exemption the moment a `-C` route precedes
/// it and falls back to the uncertainty floor this rule exists to remove.
#[test]
fn routed_ref_readings_invent_no_unrelated_git_owners() {
    let worktree = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(worktree.path().join(".git")).unwrap();
    std::fs::create_dir_all(worktree.path().join("sub")).unwrap();
    for command in [
        "git -C sub symbolic-ref --short HEAD",
        "git -C sub name-rev --name-only HEAD",
        "git -C sub show-branch",
        "git -C sub check-ref-format --branch main",
        "git -C sub var -l",
        "git -C sub patch-id --stable",
        "git -C sub stripspace --strip-comments",
        "git -C sub check-mailmap --stdin",
        "git -C sub interpret-trailers --parse",
    ] {
        assert!(
            observations_in(command, worktree.path())
                .rule_matches
                .is_empty(),
            "{command}"
        );
    }
    // Naming a second operand makes git write the ref instead, so the routed
    // form keeps the review the unrouted one keeps.
    for command in [
        "git -C sub symbolic-ref HEAD refs/heads/other",
        "git -C sub symbolic-ref -d refs/heads/other",
    ] {
        let result = observations_in(command, worktree.path());
        assert!(!result.rule_matches.is_empty(), "{command}");
        assert!(
            result.rule_matches.iter().all(|item| item.uncertainty),
            "{command}"
        );
    }
}

#[test]
fn a_submodule_status_listing_invents_no_unrelated_git_owners() {
    for command in [
        "git submodule",
        "git submodule status",
        "git submodule status -q",
        "git submodule status --quiet",
        "git submodule status vendor/lib",
    ] {
        assert!(observations(command).rule_matches.is_empty(), "{command}");
    }
    for command in [
        "git submodule status --cached",
        "git submodule status --cached -- vendor/lib",
        "git submodule status --recursive",
        "git submodule update",
        "git submodule update --init --recursive",
        "git submodule foreach git status",
        "git submodule add https://example.invalid/lib vendor/lib",
        "git submodule deinit vendor/lib",
    ] {
        let result = observations(command);
        assert!(!result.rule_matches.is_empty(), "{command}");
        assert!(
            result.rule_matches.iter().all(|item| item.uncertainty),
            "{command}"
        );
    }
}

fn after_global_options(command: &str) -> Option<Vec<String>> {
    let arguments: Vec<String> = command
        .split_whitespace()
        .skip(1)
        .map(str::to_owned)
        .collect();
    routed_arguments(&arguments, crate::pretool::PathContext::default()).map(<[String]>::to_vec)
}

/// `--no-replace-objects` turns off the replacement refs and
/// `--literal-pathspecs` turns off pathspec magic, so neither chooses a
/// program or moves the repository Git reads: the words after them name the
/// same operation the proof reads without them. An option that starts the
/// pager or widens what a pathspec reaches is left where it stands, so the
/// operation the proof looks for is not there.
#[test]
fn inert_global_options_leave_the_operation_the_proof_reads() {
    for command in [
        "git --no-replace-objects status",
        "git --literal-pathspecs status",
        "git --no-replace-objects --literal-pathspecs --no-pager status",
    ] {
        assert_eq!(
            after_global_options(command).as_deref(),
            Some(&["status".to_owned()][..]),
            "{command}"
        );
    }
    for command in [
        "git --paginate status",
        "git --bare status",
        "git --glob-pathspecs status",
        "git --icase-pathspecs status",
    ] {
        let rest = after_global_options(command).expect("the scanner stops at the option");
        assert!(
            rest.first().is_some_and(|word| word.starts_with('-')),
            "{command}"
        );
    }
}

/// A comparison or commit listing spelled with a plumbing name is the same
/// read as the porcelain one beside it. Without an owner of its own each fell
/// to the catch-all, which leaves every git rule uncertain and sends ordinary
/// work to review; each now answers to the read permission it belongs to, and
/// exactly that one.
#[test]
fn read_plumbing_answers_to_the_porcelain_owner_it_belongs_to() {
    for (command, rule_id) in [
        (
            "git diff-tree --no-commit-id --name-only -r HEAD",
            "command.git.diff",
        ),
        ("git diff-tree -r --stat HEAD", "command.git.diff"),
        ("git cherry -v main", "command.git.log"),
    ] {
        let matches = observations(command).rule_matches;
        assert_eq!(matches.len(), 1, "{command}");
        assert_eq!(matches[0].rule_id, rule_id, "{command}");
        assert!(!matches[0].uncertainty, "{command}");
    }
}

/// `git whatchanged` is `git log` with each commit's raw diff attached, and
/// `git range-diff` prints the comparison `git diff` owns across two ranges
/// of commits that are already recorded. Neither had an owner of its own, so
/// each fell to the blanket attribution every unnamed subcommand reaches,
/// which reports all forty-three git rules as uncertain and sends an everyday
/// read to review. Each now answers to the read permission it belongs to, so
/// the permission a user disables works on the spelling they disabled it for.
#[test]
fn the_change_listings_answer_to_the_read_owner_they_belong_to() {
    for (command, rule_id) in [
        ("git whatchanged -3", "command.git.log"),
        ("git whatchanged --oneline -5", "command.git.log"),
        ("git range-diff main...HEAD", "command.git.diff"),
        ("git range-diff HEAD~1...HEAD", "command.git.diff"),
    ] {
        let matches = observations(command).rule_matches;
        assert_eq!(matches.len(), 1, "{command}");
        assert_eq!(matches[0].rule_id, rule_id, "{command}");
        assert!(!matches[0].uncertainty, "{command}");
    }
}

/// `git annotate` is `git blame` printed in another format: the same walk,
/// the same options and the same `blame.*` settings. Without an owner it fell
/// to the blanket attribution every unnamed subcommand reaches, which reports
/// each git rule as uncertain and leaves an everyday read with a floor no
/// approval and no contained workspace can settle.
#[test]
fn the_other_spelling_of_blame_answers_to_the_blame_owner() {
    for (annotate, blame) in [
        ("git annotate src/index.ts", "git blame src/index.ts"),
        (
            "git annotate -L 1,20 src/index.ts",
            "git blame -L 1,20 src/index.ts",
        ),
        (
            "git annotate --textconv src/index.ts",
            "git blame --textconv src/index.ts",
        ),
    ] {
        let read = |command: &str| -> Vec<(String, bool)> {
            observations(command)
                .rule_matches
                .iter()
                .map(|entry| (entry.rule_id.to_string(), entry.uncertainty))
                .collect()
        };
        assert_eq!(read(annotate), read(blame), "{annotate}");
    }
    assert!(settles("git annotate src/index.ts"));
}

/// A bisect session moves `HEAD` across the history it is searching, so it
/// has its own owner. Before it had one it fell to the blanket attribution
/// every unnamed subcommand reaches, which reports each git rule as
/// uncertain and leaves nothing an approval can settle.
#[test]
fn a_bisect_session_carries_its_own_rule() {
    for command in [
        "git bisect start",
        "git bisect start HEAD HEAD~10",
        "git bisect good",
        "git bisect bad HEAD",
        "git bisect skip",
        "git bisect reset",
        "git bisect terms",
        "git bisect replay /tmp/session.log",
        "git bisect run ./flaky.sh",
    ] {
        let result = observations(command);
        assert_eq!(
            result
                .rule_matches
                .iter()
                .map(|item| item.rule_id)
                .collect::<Vec<_>>(),
            vec!["command.git.bisect"],
            "{command}"
        );
        assert!(
            result.rule_matches.iter().all(|item| !item.uncertainty),
            "{command}"
        );
    }
}

/// `git bisect log` prints the session and writes nothing, and the read it
/// is recognised by is read before any rule is attributed, so naming bisect
/// does not take that silence away.
#[test]
fn printing_a_bisect_session_stays_silent() {
    assert!(observations("git bisect log").rule_matches.is_empty());
}

/// A commit's notes, a replacement ref and a maintenance run each move
/// something the repository keeps, so each has its own owner. Before they had
/// one they fell to the blanket attribution every unnamed subcommand reaches,
/// which reports each git rule as uncertain and leaves nothing an approval
/// can settle.
#[test]
fn the_records_beside_the_history_carry_their_own_rules() {
    for (command, rule) in [
        ("git notes add -m fix HEAD", "command.git.notes"),
        ("git notes edit HEAD", "command.git.notes"),
        ("git notes remove HEAD", "command.git.notes"),
        ("git notes prune", "command.git.notes"),
        ("git replace HEAD~1 HEAD", "command.git.replace"),
        ("git replace --edit HEAD", "command.git.replace"),
        ("git replace -d HEAD", "command.git.replace"),
        ("git maintenance run", "command.git.maintenance"),
        ("git maintenance start", "command.git.maintenance"),
        ("git maintenance register", "command.git.maintenance"),
    ] {
        let result = observations(command);
        assert_eq!(
            result
                .rule_matches
                .iter()
                .map(|item| item.rule_id)
                .collect::<Vec<_>>(),
            vec![rule],
            "{command}"
        );
        assert!(
            result.rule_matches.iter().all(|item| !item.uncertainty),
            "{command}"
        );
    }
}

/// `git replace` with no object prints the replacements the repository has,
/// and that read is recognised before any rule is attributed, so naming
/// replace does not take its silence away.
///
/// The routed spellings are here because they are recognised on a different
/// path: a bare listing is admitted by the bounded inspection, while one
/// behind `-C` is admitted only if the subcommand is also on the read path
/// the pretool proofs use. A listing recognised on one path and not the other
/// would put the routed form back on the uncertainty floor this rule exists
/// to remove.
#[test]
fn printing_the_replacement_refs_stays_silent() {
    for command in [
        "git replace",
        "git replace -l",
        "git replace --list refs/replace/*",
        "git replace --format=long -l",
    ] {
        assert!(observations(command).rule_matches.is_empty(), "{command}");
    }
    // A `-C` route is only admitted into a checkout, so the listing behind one
    // is read where git enters.
    let worktree = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(worktree.path().join(".git")).unwrap();
    std::fs::create_dir_all(worktree.path().join("sub")).unwrap();
    for command in ["git -C sub replace --list", "git -C sub replace"] {
        assert!(
            observations_in(command, worktree.path())
                .rule_matches
                .is_empty(),
            "{command}"
        );
    }
    // The spellings that write a replacement ref keep their rule wherever they
    // are routed from.
    for command in ["git replace HEAD HEAD~1", "git -C sub replace -d HEAD"] {
        assert_eq!(
            observations_in(command, worktree.path())
                .rule_matches
                .iter()
                .map(|item| item.rule_id)
                .collect::<Vec<_>>(),
            vec!["command.git.replace"],
            "{command}"
        );
    }
}

fn settles(command: &str) -> bool {
    let model = crate::parse_command(
        &serde_json::from_value(serde_json::json!({"command": command})).unwrap(),
    )
    .unwrap();
    subcommand_settles_uncertainty(&model.segments[0])
}

/// A maintenance run installs scheduler jobs, so an explicit Allow cannot
/// settle it even though it now has a definite owner. Naming it turns an
/// uncertainty floor into a review a contained workspace can carry.
#[test]
fn a_maintenance_run_stays_outside_the_allow_scope() {
    for command in ["git maintenance run", "git maintenance start"] {
        assert!(!settles(command), "{command}");
    }
    for command in ["git notes add -m fix HEAD", "git replace -d HEAD"] {
        assert!(settles(command), "{command}");
    }
}

/// Naming a subcommand narrows only that subcommand. One with no owner still
/// reports every git rule as uncertain, which is what keeps an unmodelled
/// spelling from passing as a modelled one.
#[test]
fn a_subcommand_without_an_owner_still_reaches_every_rule() {
    for command in ["git gc --aggressive", "git repack -ad"] {
        let result = observations(command);
        assert!(result.rule_matches.len() > 1, "{command}");
        assert!(
            result.rule_matches.iter().all(|item| item.uncertainty),
            "{command}"
        );
        assert!(
            result
                .rule_matches
                .iter()
                .any(|item| item.rule_id == "command.git.bisect"),
            "{command}"
        );
    }
}

/// `git diff-index --quiet HEAD` is the dirty-tree check scripts run before
/// they commit, and `git diff-index --cached --name-only HEAD` lists what is
/// staged. Both read the comparison `diff` owns, so each names that one rule
/// instead of leaving every git rule uncertain, and a staged read that writes
/// a patch file still answers to the index owner.
#[test]
fn the_scripted_index_comparison_reads_what_diff_owns() {
    let worktree = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(worktree.path().join(".git")).unwrap();

    let rules = |command: &str| {
        let mut names: Vec<&str> = observations_in(command, worktree.path())
            .rule_matches
            .iter()
            .map(|item| item.rule_id)
            .collect();
        names.sort_unstable();
        names
    };
    for command in [
        "git diff-index --quiet HEAD",
        "git diff-index --cached --name-only HEAD",
        "git diff-index -r --name-status HEAD",
    ] {
        assert_eq!(rules(command), ["command.git.diff"], "{command}");
    }
    // Writing the comparison to a file is not the read the diff proof admits.
    assert!(
        rules("git diff-index --cached --output=/tmp/staged.patch HEAD")
            .contains(&"command.git.index-inspection")
    );
}

/// `git diff-files --quiet` is the unstaged half of the dirty-tree check, and
/// `git diff-files --name-only` lists what has been edited but not staged.
/// Both read the comparison `diff` owns, so each names that one rule instead
/// of leaving every git rule uncertain.
#[test]
fn the_unstaged_index_comparison_reads_what_diff_owns() {
    let worktree = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(worktree.path().join(".git")).unwrap();

    let rules = |command: &str| {
        let mut names: Vec<&str> = observations_in(command, worktree.path())
            .rule_matches
            .iter()
            .map(|item| item.rule_id)
            .collect();
        names.sort_unstable();
        names
    };
    for command in [
        "git diff-files --quiet",
        "git diff-files --name-only",
        "git diff-files -p",
    ] {
        assert_eq!(rules(command), ["command.git.diff"], "{command}");
    }
}

/// `-C $HOME/proj` is proved in its `~` spelling, which the shell neither
/// splits nor matches against the filesystem. The expansion is both, so a
/// home Git would not receive as one word has to keep its review: with home
/// named `guard home -c core.pager=x`, the shell hands Git options the tilde
/// spelling never named.
#[test]
fn a_home_variable_route_needs_a_home_that_reaches_git_as_one_word() {
    let root = tempfile::tempdir().unwrap();
    let root = crate::runtime_read_paths::canonicalize_text(root.path()).unwrap();
    let route = |home: &str| {
        let home = root.join(home);
        let project = home.join("proj");
        std::fs::create_dir_all(project.join(".git")).unwrap();
        let model = crate::parse_command(
            &serde_json::from_value(
                serde_json::json!({"command": "git -C $HOME/proj status --short"}),
            )
            .unwrap(),
        )
        .unwrap();
        let home = home.to_string_lossy().into_owned();
        let cwd = project.to_string_lossy().into_owned();
        routed_arguments(
            &model.segments[0].arguments,
            crate::pretool::PathContext {
                home_dir: Some(home.as_str()),
                cwd: Some(cwd.as_str()),
                ..crate::pretool::PathContext::default()
            },
        )
        .map(<[String]>::to_vec)
    };
    assert_eq!(
        route("guardhome"),
        Some(vec!["status".to_owned(), "--short".to_owned()])
    );
    assert_eq!(route("guard home"), None);
    // Windows cannot hold a folder whose name has a `*`.
    if cfg!(unix) {
        assert_eq!(route("guard*home"), None);
    }
}

/// `git-stage(1)` is documented as a synonym of `git-add(1)`. The rule owner
/// lookup read the subcommand word, so `stage` matched no porcelain owner and
/// every Git rule was attributed as uncertain. A full Git Allow settled all of
/// them and the shipped default permissions did not, so a user with the Git
/// extension enabled had `git add -A` run and `git stage -A` ask.
#[test]
fn the_staging_synonym_owns_the_same_rules_as_adding() {
    let owners = |command: &str| {
        let mut ids: Vec<(&str, bool)> = observations(command)
            .rule_matches
            .iter()
            .map(|item| (item.rule_id, item.uncertainty))
            .collect();
        ids.sort_unstable();
        ids
    };
    for (adding, staging) in [
        ("git add -A", "git stage -A"),
        ("git add --all", "git stage --all"),
        ("git add -u", "git stage -u"),
        ("git add -- src/index.ts", "git stage -- src/index.ts"),
    ] {
        assert_eq!(owners(adding), owners(staging), "{staging} vs {adding}");
    }
    // `add` is a fixed built-in with a declarative owner, so it attributes
    // nothing. The comparison above is only meaningful because a word this
    // lookup does not recognise raises every Git rule instead, which is what
    // `stage` used to do.
    assert!(
        owners("git frobnicate -A").len() > 1,
        "an unrecognised subcommand must still raise the Git rules"
    );
}

fn status_uncertain(command: &str) -> bool {
    let model = crate::parse_command(
        &serde_json::from_value(serde_json::json!({"command": command})).unwrap(),
    )
    .unwrap();
    // A context the layer refuses outright is stricter than uncertainty.
    let Ok(observations) = crate::command_compatibility::compatibility_observations(&model, None)
    else {
        return true;
    };
    observations
        .rule_matches
        .iter()
        .find(|item| item.rule_id == "command.git.status")
        .unwrap_or_else(|| panic!("{command}: no status match"))
        .uncertainty
}

/// Agents name a folder once and reuse it: `out_dir=/tmp/report; git status`.
/// A lowercase shell variable is not one Git or a program it starts reads, so
/// the later Git read is not steered by it, nor by a capitalised name no
/// program reads to choose what it runs. Git's own settings, curl's proxy
/// names and the names a shell ties to its state still steer it, and any
/// non-Git program after the assignment stays steered.
#[test]
fn a_plain_shell_variable_does_not_steer_a_later_git_read() {
    for command in [
        "out_dir=/tmp/report; git status --short",
        "work_dir=\"$HOME/projects\"; git status --short",
        "a=1; b2=2; git status --short",
    ] {
        assert!(!status_uncertain(command), "{command}");
    }
    for command in [
        // `git status` can write the index and run the `post-index-change`
        // or fsmonitor hook, which reads any name the session exported.
        "REF=HEAD; git status --short",
        "N=3; X=1; git status --short",
        "PAGER=/tmp/x; git status --short",
        "GIT_DIR=/tmp/elsewhere; git status --short",
        "http_proxy=http://127.0.0.1:9; git status --short",
        "cdpath=/tmp; git status --short",
        "out_dir=/tmp/r; EDITOR=/tmp/x; git status --short",
        "LESS=-R; git status --short",
        "MANPAGER=/tmp/x; git status --short",
        "GNUPGHOME=/tmp/x; git status --short",
        "FZF_DEFAULT_COMMAND=/tmp/x; git status --short",
        "MALLOC_CONF=x; git status --short",
        "USERPROFILE=/tmp/x; git status --short",
        "PERL5LIB=/tmp/x; git status --short",
        "SSL_CERT_FILE=/tmp/x; git status --short",
        "NO_PROXY=x; git status --short",
    ] {
        assert!(status_uncertain(command), "{command}");
    }
}

#[cfg(unix)]
#[test]
fn a_home_relative_route_resolves_operands_under_home() {
    assert_eq!(
        super::operand_directory(Some("/work/cwd"), Some("~/project"), Some("/home/dev")),
        Some(std::path::PathBuf::from("/home/dev/project"))
    );
    assert_eq!(
        super::operand_directory(Some("/work/cwd"), Some("~"), Some("/home/dev")),
        Some(std::path::PathBuf::from("/home/dev"))
    );
    assert_eq!(
        super::operand_directory(Some("/work/cwd"), Some("~/project"), None),
        None
    );
    assert_eq!(
        super::operand_directory(Some("/work/cwd"), Some("sub"), Some("/home/dev")),
        Some(std::path::PathBuf::from("/work/cwd/sub"))
    );
}
