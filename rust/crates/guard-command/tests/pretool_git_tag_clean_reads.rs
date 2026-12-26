use crate::git_helper_fixture as fixture;
use fixture::*;
use serde_json::json;

fn decide(
    harness: &str,
    command: &str,
    home: &std::path::Path,
    repository: &std::path::Path,
) -> (String, String) {
    let result = evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&github_controls("enabled")),
        None,
        home.to_str(),
        repository.to_str(),
    );
    // The reason code says which rule answered, so a surprising decision
    // names it instead of leaving the reader to guess.
    (result.decision, result.reason_code)
}

fn repository_fixture(name: &str) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/git-clean-read-fixtures")
        .join(format!("guard-git-{name}-{}", std::process::id()));
    let home = root.join("home");
    let repository = root.join("repository");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&repository).unwrap();
    let [root, home, repository] =
        [root, home, repository].map(|folder| std::fs::canonicalize(folder).unwrap());
    assert!(std::process::Command::new("git")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .env_remove("GIT_TEMPLATE_DIR")
        .args(["init", "--quiet"])
        .arg(&repository)
        .status()
        .unwrap()
        .success());
    (root, home, repository)
}

#[test]
fn tag_listing_is_allowed_and_tag_writes_stay_reviewed() {
    let (root, home, repository) = repository_fixture("tag");
    let _cleanup = FixtureCleanup(root);
    let config = repository.join(".git/config");
    for (settings, command, expected) in [
        ("", "git tag --list", "allow"),
        ("", "git tag -l", "allow"),
        ("", "git tag -li", "allow"),
        ("", "git tag --list v1.*", "allow"),
        ("", "git tag -l release-*", "allow"),
        ("", "git tag --list --sort=-creatordate", "allow"),
        ("", "git tag --list --points-at=HEAD", "allow"),
        ("", "git --no-pager tag --list", "allow"),
        ("", "git tag --list | cat", "allow"),
        // A bare `git tag` lists, but the same spelling with an operand
        // creates one, so only an explicit listing is proven.
        ("", "git tag", "review"),
        ("", "git tag v1.0.0", "review"),
        ("", "git tag v1.0.0 HEAD", "review"),
        ("", "git tag -a v1.0.0 -m release", "review"),
        ("", "git tag -d v1.0.0", "review"),
        ("", "git tag --delete v1.0.0", "review"),
        ("", "git tag -f v1.0.0", "review"),
        ("", "git tag -s v1.0.0", "review"),
        ("", "git tag --list '--format=%(refname)'", "allow"),
        ("", "git tag --list '--format=%(signature)'", "review"),
        ("", "git tag -l -n", "review"),
        // The configured pager is a program the listing would start.
        (
            "",
            "git -c pager.tag=./synthetic-never-execute tag --list",
            "review",
        ),
        (
            "[pager]\ntag = ./synthetic-never-execute\n",
            "git tag --list",
            "review",
        ),
        (
            "[core]\npager = ./synthetic-never-execute\n",
            "git tag --list",
            "review",
        ),
        (
            "[core]\npager = ./synthetic-never-execute\n",
            "git tag --list | cat",
            "allow",
        ),
        // A listing renders no diff, so a configured external driver is not a
        // program it would start.
        (
            "[diff]\nexternal = ./synthetic-never-execute\n",
            "git tag --list",
            "allow",
        ),
    ] {
        std::fs::write(&config, settings).unwrap();
        for harness in ["omp", "zcode"] {
            let (decision, reason_code) = decide(harness, command, &home, &repository);
            if expected == "review" {
                assert_ne!(
                    decision, "allow",
                    "{harness}: {command}: {settings}: {reason_code}"
                );
            } else {
                assert_eq!(
                    decision, expected,
                    "{harness}: {command}: {settings}: {reason_code}"
                );
            }
        }
    }
}

#[test]
fn clean_preview_is_allowed_and_removal_stays_reviewed() {
    let (root, home, repository) = repository_fixture("clean");
    let _cleanup = FixtureCleanup(root);
    let config = repository.join(".git/config");
    for (settings, command, expected) in [
        ("", "git clean -n", "allow"),
        ("", "git clean --dry-run", "allow"),
        ("", "git clean -nd", "allow"),
        ("", "git clean -ndx", "allow"),
        ("", "git clean -n -X", "allow"),
        ("", "git clean -n -q", "allow"),
        ("", "git clean -n -e build", "allow"),
        ("", "git clean -n --exclude=build", "allow"),
        ("", "git clean -n -- src tests", "allow"),
        ("", "git clean --dry-run -d src", "allow"),
        // The preview prints names without a pager, so a configured one
        // never runs.
        (
            "[core]\npager = ./synthetic-never-execute\n",
            "git clean -n",
            "allow",
        ),
        // The preview renders no diff either.
        (
            "[diff]\nexternal = ./synthetic-never-execute\n",
            "git clean -n",
            "allow",
        ),
        // Finding the untracked paths refreshes the index, which starts a
        // configured monitor.
        (
            "[core]\nfsmonitor = ./synthetic-never-execute\n",
            "git clean -n",
            "review",
        ),
        ("[core]\nfsmonitor = false\n", "git clean -n", "allow"),
        ("", "git clean", "review"),
        ("", "git clean -d", "review"),
        ("", "git clean -f", "review"),
        ("", "git clean -fd", "review"),
        ("", "git clean --force", "review"),
        ("", "git clean -i", "review"),
        ("", "git clean --interactive", "review"),
        ("", "git clean -n -f", "review"),
        ("", "git clean -nf", "review"),
        ("", "git clean -n --no-dry-run", "review"),
    ] {
        std::fs::write(&config, settings).unwrap();
        for harness in ["omp", "zcode"] {
            let (decision, reason_code) = decide(harness, command, &home, &repository);
            if expected == "review" {
                assert_ne!(
                    decision, "allow",
                    "{harness}: {command}: {settings}: {reason_code}"
                );
            } else {
                assert_eq!(
                    decision, expected,
                    "{harness}: {command}: {settings}: {reason_code}"
                );
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn apply_check_reads_a_patch_kept_outside_the_checkout() {
    let (root, home, repository) = repository_fixture("apply-outside");
    let _cleanup = FixtureCleanup(root.clone());
    let patch = root.join("fix.patch");
    let source = repository.join("x.ts");
    std::fs::write(&patch, "synthetic patch\n").unwrap();
    std::fs::write(&source, "export const x = 1;\n").unwrap();
    let private = home.join(".env");
    std::fs::write(&private, "TOKEN=synthetic\n").unwrap();
    std::os::unix::fs::symlink(&private, root.join("linked.patch")).unwrap();
    let patch = patch.display();
    let source = source.display();
    let linked = root.join("linked.patch");
    let linked = linked.display();
    let private = private.display();
    let missing = root.join("missing.patch");
    let missing = missing.display();
    for (command, expected) in [
        (
            format!("git apply --check {patch} 2>&1 | head -10"),
            "allow",
        ),
        (format!("git apply --check {patch} {source}"), "allow"),
        (format!("git apply --stat {patch}"), "allow"),
        (format!("git apply --check --verbose -- {patch}"), "allow"),
        // A link to a private file, a private file itself, a patch that is not
        // there and the writing forms keep their review.
        (format!("git apply --check {linked}"), "review"),
        (format!("git apply --check {private}"), "review"),
        (format!("git apply --check {missing}"), "review"),
        (format!("git apply {patch}"), "review"),
        (format!("git apply --check --apply {patch}"), "review"),
        (format!("git apply --check --index {patch}"), "review"),
        (
            format!("git apply --check {patch} --output={patch}.out"),
            "review",
        ),
        (format!("git apply --check /tmp/../{patch}"), "review"),
    ] {
        for harness in ["omp", "zcode"] {
            let (decision, reason_code) = decide(harness, &command, &home, &repository);
            if expected == "review" {
                assert_ne!(decision, "allow", "{harness}: {command}: {reason_code}");
            } else {
                assert_eq!(decision, expected, "{harness}: {command}: {reason_code}");
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn git_previews_only_screened_text_patches_in_notes() {
    let (root, home, repository) = repository_fixture("apply-notes");
    let _cleanup = FixtureCleanup(root);
    let notes = home.join(".codex/plans/changes");
    std::fs::create_dir_all(&notes).unwrap();
    let patch = notes.join("feature.patch");
    let body = "diff --git a/widget.txt b/widget.txt\nnew file mode 100644\n--- /dev/null\n+++ b/widget.txt\n@@ -0,0 +1 @@\n+green\n";
    let edit = "diff --git a/one b/one\nindex 1234567..abc1234 100755\n--- a/one\n+++ b/one\n@@ -1 +1 @@\n--- old comment\n+++ counter\n@@ -5,2 +5,2 @@ label\n context\n-red\n+blue\n";
    std::fs::write(&patch, format!("{edit}{body}")).unwrap();
    let path = patch.display();
    let repo = repository.display();
    for command in [
        format!("git -C {repo} apply --check --verbose {path}"),
        format!("git apply -v --check -- {path} 2>&1 | head -10"),
        format!("git apply --numstat {path}"),
    ] {
        let (decision, reason) = decide("omp", &command, &home, &repository);
        assert_eq!(decision, "allow", "{command}: {reason}");
    }
    for flags in [
        "--check -p2",
        "--check --apply",
        "--check --unsafe-paths",
        "--index",
    ] {
        let command = format!("git apply {flags} {path}");
        assert_ne!(decide("omp", &command, &home, &repository).0, "allow");
    }
    let check = format!("git apply --check {path}");
    for invalid in [
        body.replace("widget.txt", ".env"),
        body.replace("widget.txt", "secrets/config"),
        body.replace("widget.txt", "../other"),
        body.replace("+++ b/widget.txt", "+++ b/other"),
        body.replace("100644", "120000"),
        edit.replace("100755", "120000"),
        edit.replace(
            "red",
            &format!("tool --keystore-password \"{}{}\"", "wutch", "sayykay"),
        ),
        edit.replace("-1 +1", "-1,2 +1"),
        format!("{body}--- a/other\n+++ b/other\n@@ -1 +1 @@\n-old\n+new\n"),
        format!("{body}GIT binary patch\n"),
        format!("{body}\0"),
    ] {
        std::fs::write(&patch, format!("{edit}{invalid}")).unwrap();
        assert_ne!(decide("omp", &check, &home, &repository).0, "allow");
    }
    let sub = repository.join("sub");
    std::fs::create_dir_all(sub.join("sub")).unwrap();
    std::fs::write(&patch, body.replace("widget.txt", "sub/widget.txt")).unwrap();
    std::os::unix::fs::symlink(&patch, sub.join("sub/widget.txt")).unwrap();
    assert_eq!(decide("omp", &check, &home, &sub).0, "allow");
    std::os::unix::fs::symlink(&patch, sub.join("widget.txt")).unwrap();
    assert_ne!(decide("omp", &check, &home, &sub).0, "allow");
    std::fs::write(&patch, body).unwrap();
    std::fs::write(
        repository.join(".git/config"),
        "[core]\nfsmonitor = helper\n",
    )
    .unwrap();
    assert_ne!(decide("omp", &check, &home, &repository).0, "allow");
    std::fs::write(repository.join(".git/config"), "").unwrap();
    std::fs::hard_link(&patch, notes.join("copy.diff")).unwrap();
    assert_ne!(decide("omp", &check, &home, &repository).0, "allow");
}

#[test]
fn patch_checks_screen_filters_even_for_ignored_inputs() {
    let (root, home, repository) = repository_fixture("patch-filters");
    let _cleanup = FixtureCleanup(root);
    std::fs::write(
        repository.join(".git/config"),
        "[filter \"sample\"]\nclean = ./synthetic-never-execute\n",
    )
    .unwrap();
    std::fs::write(repository.join("item.txt"), "old\n").unwrap();
    std::fs::write(repository.join(".gitignore"), "item.txt\n").unwrap();
    let patch = "diff --git a/item.txt b/item.txt\n--- a/item.txt\n+++ b/item.txt\n@@ -1 +1 @@\n-old\n+new\n";
    std::fs::write(repository.join("edit.patch"), patch).unwrap();
    let saved = home.join(".codex/plans/edit.patch");
    std::fs::create_dir_all(saved.parent().unwrap()).unwrap();
    std::fs::write(&saved, patch).unwrap();
    let check = |command: &str| decide("omp", command, &home, &repository).0;
    assert_eq!(check("git apply --check edit.patch"), "allow");
    std::fs::write(repository.join(".gitattributes"), "*.txt filter=sample\n").unwrap();
    assert_ne!(check("git apply --check edit.patch"), "allow");
    assert_ne!(
        check(&format!("git apply -v --check {}", saved.display())),
        "allow"
    );
    assert_eq!(check("git apply --numstat edit.patch"), "allow");
}

#[test]
fn apply_check_is_allowed_and_patching_stays_reviewed() {
    let (root, home, repository) = repository_fixture("apply");
    let _cleanup = FixtureCleanup(root);
    let config = repository.join(".git/config");
    for (settings, command, expected) in [
        ("", "git apply --check feature.patch", "allow"),
        ("", "git apply --check -p1 feature.patch", "allow"),
        ("", "git apply --check --verbose feature.patch", "allow"),
        ("", "git apply --check --stat feature.patch", "allow"),
        // Each report turns applying off, so none of them writes.
        ("", "git apply --stat feature.patch", "allow"),
        ("", "git apply --numstat feature.patch", "allow"),
        ("", "git apply --summary feature.patch", "allow"),
        ("", "git apply --stat --apply feature.patch", "review"),
        ("", "git apply --numstat --index feature.patch", "review"),
        (
            "",
            "git apply --check --whitespace=error feature.patch",
            "allow",
        ),
        (
            "",
            "git apply --check --exclude=build feature.patch",
            "allow",
        ),
        // The shell gets the pattern first, so the word names whatever the
        // working directory held rather than the paths the spelling says.
        (
            "",
            "git apply --check --exclude=build/* feature.patch",
            "review",
        ),
        ("", "git apply --check -- patches/one.diff", "allow"),
        ("", "git apply --check feature.patch | cat", "allow"),
        // The check prints its report without a pager or a diff driver.
        (
            "[core]\npager = ./synthetic-never-execute\n",
            "git apply --check --verbose feature.patch",
            "allow",
        ),
        // Reading the files the patch names refreshes the index, which
        // starts a configured monitor.
        (
            "[core]\nfsmonitor = ./synthetic-never-execute\n",
            "git apply --check --verbose feature.patch",
            "review",
        ),
        (
            "[core]\nfsmonitor = false\n",
            "git apply --check --verbose feature.patch",
            "allow",
        ),
        // Every form that writes something, reaches outside the workspace or
        // carries an option this grammar does not know keeps its review.
        ("", "git apply feature.patch", "review"),
        ("", "git apply --check --index feature.patch", "review"),
        ("", "git apply --check --cached feature.patch", "review"),
        ("", "git apply --check --3way feature.patch", "review"),
        ("", "git apply --check --reject feature.patch", "review"),
        (
            "",
            "git apply --check --unsafe-paths feature.patch",
            "review",
        ),
        (
            "",
            "git apply --check --directory=src feature.patch",
            "review",
        ),
        (
            "",
            "git apply --check --build-fake-ancestor=ancestor feature.patch",
            "review",
        ),
        ("", "git apply --check --output=out feature.patch", "review"),
        (
            "",
            "git apply --check --whitespace=fix feature.patch",
            "review",
        ),
        ("", "git apply --check ../outside.patch", "review"),
        ("", "git apply --check -", "review"),
    ] {
        std::fs::write(&config, settings).unwrap();
        for harness in ["omp", "zcode"] {
            let (decision, reason_code) = decide(harness, command, &home, &repository);
            if expected == "review" {
                assert_ne!(
                    decision, "allow",
                    "{harness}: {command}: {settings}: {reason_code}"
                );
            } else {
                assert_eq!(
                    decision, expected,
                    "{harness}: {command}: {settings}: {reason_code}"
                );
            }
        }
    }
}
