//! `git diff <commit>` cleans only tracked files.
//!
//! A machine with `git lfs install` defines a clean filter globally, so every
//! working-tree diff asks whether a filter applies. A diff against a commit
//! walks the index like a plain `git diff`, and an untracked file never takes
//! part, but the proof still asked about every untracked path too. In a
//! checkout of tens of thousands of files that full listing ran past the
//! hook's budget, and `git diff origin/main -- app` went to review.
use crate::git_helper_fixture as fixture;
use fixture::*;
use serde_json::json;

fn unique_fixture_root() -> std::path::PathBuf {
    let base = std::env::temp_dir();
    let stamp = crate::unique_nanos::unique_nanos();
    for attempt in 0..32 {
        let root = base.join(format!(
            "guard-diff-revision-filters-{}-{stamp}-{attempt}",
            std::process::id()
        ));
        match std::fs::create_dir(&root) {
            Ok(()) => return root,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => panic!("create isolated fixture root: {error}"),
        }
    }
    panic!("could not allocate an isolated fixture root");
}

fn decision(home: &std::path::Path, repository: &std::path::Path, command: &str) -> String {
    let controls = github_controls("enabled");
    let mut seen = Vec::new();
    for harness in ["omp", "codex"] {
        let result = evaluate_pre_tool_envelope_with_context(
            harness,
            "PreToolUse",
            &json!({"tool_name":"bash", "tool_input":{"command":command}}),
            Some(&controls),
            None,
            home.to_str(),
            repository.to_str(),
        );
        seen.push(format!(
            "{harness}={}:{}",
            result.decision, result.reason_code
        ));
    }
    seen.join(" ")
}

#[test]
fn revision_diffs_ignore_filters_on_untracked_files() {
    let root = unique_fixture_root();
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let repository = root.join("repository");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(repository.join("src")).unwrap();
    let marker = root.join("filter-executed");
    let marker_command = format!(
        "touch '{}'",
        marker
            .to_string_lossy()
            .replace('\\', "/")
            .replace('\'', "'\\''")
    );
    let quoted = serde_json::to_string(&marker_command).unwrap();
    std::fs::write(
        home.join(".gitconfig"),
        format!(
            "[filter \"synthetic\"]\n\tclean = {quoted}\n\tsmudge = {quoted}\n\
             [user]\n\tname = Fixture\n\temail = fixture@example.invalid\n\
             [commit]\n\tgpgsign = false\n"
        ),
    )
    .unwrap();
    std::fs::write(repository.join("src/app.ts"), "export const a = 1;\n").unwrap();
    git(&home, &root, &["init", "--quiet", "repository"]);
    git(&home, &repository, &["add", "src/app.ts"]);
    git(&home, &repository, &["commit", "--quiet", "-m", "fixture"]);
    std::fs::write(repository.join("src/app.ts"), "export const a = 2;\n").unwrap();
    // Untracked notes whose own attributes file sends them through the filter.
    std::fs::create_dir_all(repository.join("notes")).unwrap();
    std::fs::write(
        repository.join("notes/.gitattributes"),
        "* filter=synthetic\n",
    )
    .unwrap();
    std::fs::write(repository.join("notes/draft.txt"), "draft\n").unwrap();

    for command in [
        "git diff HEAD",
        "git diff HEAD -- src",
        "git diff HEAD --stat -- src src/app.ts",
        "git diff HEAD~0 -- src | grep -n const | head -20",
    ] {
        let seen = decision(&home, &repository, command);
        assert_eq!(seen.matches("=allow:").count(), 2, "{command}: {seen}");
    }
    // Two paths, one outside the work tree, are compared on disk, and a blob
    // compared with a path cleans that path, tracked or not.
    let blob = String::from_utf8(
        std::process::Command::new("git")
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .arg("-C")
            .arg(&repository)
            .args(["rev-parse", "HEAD:src/app.ts"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let raw_blob = format!("git diff {} notes/draft.txt", blob.trim());
    let raw_blob_separated = format!("git diff {} -- notes/draft.txt", blob.trim());
    let excluded_blob = format!("git diff ^{} -- notes/draft.txt", blob.trim());
    // An option value before the blob must not hide it from the proof.
    let pickaxe_blob = format!("git diff -S notes {} -- notes/draft.txt", blob.trim());
    let regex_blob = format!("git diff -G notes {} notes/draft.txt", blob.trim());
    for command in [
        "git diff ../outside.txt notes/draft.txt",
        "git diff --no-index notes src",
        "git diff HEAD:src/app.ts -- notes/draft.txt",
        "git diff HEAD:src/app.ts notes/draft.txt",
        "git diff :src/app.ts -- notes/draft.txt",
        raw_blob.as_str(),
        raw_blob_separated.as_str(),
        excluded_blob.as_str(),
        pickaxe_blob.as_str(),
        regex_blob.as_str(),
        "git diff -S notes HEAD:src/app.ts -- notes/draft.txt",
        "git diff HEAD^{tree}..HEAD:src/app.ts -- notes/draft.txt",
    ] {
        let seen = decision(&home, &repository, command);
        assert!(!seen.contains("=allow:"), "{command}: {seen}");
        assert!(!marker.exists(), "{command} ran the filter");
    }
    assert!(!marker.exists(), "evaluation must not run the filter");

    // A tracked attributes file that filters tracked sources keeps the review.
    std::fs::write(
        repository.join("src/.gitattributes"),
        "*.ts filter=synthetic\n",
    )
    .unwrap();
    git(&home, &repository, &["add", "src/.gitattributes"]);
    // Git's own index refresh may run the filter; only Guard's check is tested.
    let _ = std::fs::remove_file(&marker);
    let seen = decision(&home, &repository, "git diff HEAD -- src");
    assert!(!seen.contains("=allow:"), "tracked filter: {seen}");
    assert!(!marker.exists(), "evaluation must not run the filter");
}
