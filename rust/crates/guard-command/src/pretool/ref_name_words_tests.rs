use super::ref_names;
use crate::pretool::search_pattern_text::command_sensitive;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static FIXTURE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A working directory holding one file whose name carries a credential
/// word, so a token that reaches it can be told from a ref name.
fn fixture() -> PathBuf {
    let serial = FIXTURE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "hol-guard-ref-names-{}-{serial}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).expect("the fixture directory is created");
    std::fs::write(root.join("secrets.md"), "notes\n").expect("the document is written");
    root
}

fn model(command: &str) -> crate::CanonicalCommandV1 {
    crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    })
    .expect("the command parses")
}

fn sensitive(command: &str, cwd: &str) -> bool {
    command_sensitive(&model(command), command, Some(cwd))
}

/// A credential word inside a branch, tag or refspec names a ref, not a
/// file. Reading the whole command text sent ordinary branch work to the
/// approval center, so each of these spellings sheds the word.
#[test]
fn a_credential_word_in_a_ref_name_is_not_a_read() {
    let root = fixture();
    let cwd = root.to_str().expect("the fixture path is text");
    for command in [
        "git checkout -b fix/secret-scan-gate",
        "git checkout -B fix/secret-scan-gate",
        "git branch feat/password-rotation",
        "git branch -m feat/api-key-rotation",
        "git switch -c chore/api-key-refresh",
        "git switch --create=chore/api-key-refresh",
        "git tag v2-secret-audit",
        "git push origin fix/secret-scan-gate",
        "git log --oneline origin/add-secret-blast-radius -5",
        "git clone --branch feat/password-reset https://example.test/project.git",
        "gh run list --branch add-secret-blast-radius",
        "gh pr list --head fix/secrets-redaction",
        "gh pr create --base main --head feat/api-key-rotation",
        "gh run list --branch=feat/password-reset",
        // Git's own options come before the verb, and `--` only ends the
        // options for a verb that has no path to name.
        "git --no-pager checkout -b fix/secret-scan-gate",
        "git -p log --oneline origin/add-secret-blast-radius -5",
        "git branch -- feat/secret-rotation",
        // The revision readers name branches and ranges the same way.
        "git diff main...feat/token-refresh",
        "git show --stat feat/api-key-rotation",
        "git rev-parse --verify feat/password-reset",
        "git merge-base main feat/secret-rotation",
    ] {
        assert!(
            !sensitive(command, cwd),
            "{command} still reads as sensitive"
        );
    }
}

/// Only a token the grammar fixes as a ref name is set aside. A pathspec, a
/// `rev:path` operand and a verb with no ref position each name something
/// the command can open, so every one of them keeps its screen.
#[test]
fn a_token_that_can_reach_a_file_keeps_its_screen() {
    let root = fixture();
    let cwd = root.to_str().expect("the fixture path is text");
    for command in [
        "git log -- secrets.md",
        "git log secrets.md",
        "git show main:config/secrets.json",
        "git checkout fix/secret-scan-gate -- secrets.md",
        "gh api repos/acme/project/contents/secrets.json",
        "cat secrets.md",
        // `-x` runs its value, and a ref name holds no whitespace, so the
        // shell command it carries keeps every word it spells.
        "git rebase -x 'cat secrets.md' main",
        // A pathspec the shell may expand onto a file is not a ref name.
        "git log *secret*",
        // `-b` is the body text for the create and edit verbs.
        "gh pr create -b 'password=example-value'",
        "gh issue create -t audit -b 'password=example-value'",
        // A global option that carries a value can send git elsewhere, so
        // no name is read against this directory at all.
        "git -C project checkout -b fix/secret-scan-gate",
    ] {
        assert!(
            sensitive(command, cwd),
            "{command} lost a signal to the mask"
        );
    }
}

/// A relative ref name is only proven against the directory the command
/// starts in. Once a segment moves between directories that reading is
/// gone, so no name is set aside.
#[test]
fn a_command_that_moves_between_directories_proves_no_ref_name() {
    let root = fixture();
    let cwd = root.to_str().expect("the fixture path is text");
    let command = "cd project && git checkout -b fix/secret-scan-gate";
    assert!(ref_names(&model(command), Some(cwd), true).is_empty());
    assert!(
        sensitive(command, cwd),
        "{command} lost a signal to the mask"
    );
}

/// Without a working directory a candidate name cannot be read against the
/// session, so nothing is proven.
#[test]
fn no_working_directory_proves_no_ref_name() {
    let command = "git checkout -b fix/secret-scan-gate";
    assert!(ref_names(&model(command), None, false).is_empty());
}

fn decision(command: &str, cwd: &str) -> String {
    let request = crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    };
    crate::pretool::evaluate_pre_tool_in(&request, None, Some(cwd), None)
        .map(|decision| format!("{} {}", decision.minimum_action, decision.reason_code))
        .unwrap_or_else(|error| error)
}

/// Git's revision readers name branches and ranges as bare operands. A
/// credential word inside the branch name failed the per-argument path
/// screen, so `git log -1 feat/token-refresh` asked for fresh approval where
/// the same read of `feat/env-loader` did not. Each spelling now decides as
/// the plain branch name does.
#[test]
fn a_revision_read_of_a_credential_named_branch_decides_like_any_branch() {
    let root = fixture();
    let cwd = root.to_str().expect("the fixture path is text");
    let mut wrong = Vec::new();
    for command in [
        "git log -1 feat/WORD-refresh",
        "git log --oneline -3 origin/feat/WORD-refresh",
        "git diff main...feat/WORD-refresh",
        "git diff --stat main feat/WORD-refresh",
        "git show feat/WORD-refresh",
        "git show --stat feat/WORD-refresh",
        "git branch -d feat/WORD-refresh",
        "git merge-base main feat/WORD-refresh",
        "git cherry -v main feat/WORD-refresh",
        "git rev-parse --verify feat/WORD-refresh",
        "git rev-list --count main..feat/WORD-refresh",
        "git shortlog -sn main..feat/WORD-refresh",
        "git describe --tags feat/WORD-refresh",
        // Several reads in one command each name the branch.
        "git log -1 feat/WORD-refresh; git show --stat feat/WORD-refresh",
        "git log -1 --oneline feat/WORD-refresh; git diff --stat HEAD...feat/WORD-refresh; \
         git rev-parse --verify feat/WORD-refresh",
    ] {
        let plain = decision(&command.replace("WORD", "loader"), cwd);
        for word in ["token", "secrets", "api-key", "password"] {
            let spelled = command.replace("WORD", word);
            let got = decision(&spelled, cwd);
            if got != plain {
                wrong.push(format!("{spelled} -> {got}, plain name -> {plain}"));
            }
            if sensitive(&spelled, cwd) {
                wrong.push(format!("{spelled} still reads as sensitive"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A git step counts as creating nothing only as a plain revision read: a
/// redirect, a variable prefix, an option before the verb, another verb, or
/// an option that writes a file or starts a program each leave it out.
#[test]
fn only_a_plain_revision_read_counts_as_creating_nothing() {
    for (command, expected) in [
        ("git log -1 feat/a", true),
        ("git show --stat feat/a", true),
        ("git diff --stat main...feat/a", true),
        ("git log -1 feat/a > out.txt", false),
        ("GIT_PAGER=less git log -1 feat/a", false),
        ("git -c core.pager=less log -1 feat/a", false),
        ("git checkout feat/a", false),
        ("git diff --output=out.txt main", false),
        ("git diff --ext-diff main", false),
        ("git log --textconv -p main", false),
        // Git takes any unambiguous prefix of a long option.
        ("git diff --out=out.txt main", false),
        ("git log --textc -p main", false),
        ("git diff --ext-d main", false),
        ("git diff -o out.txt main", false),
        ("./git log -1 feat/a", false),
    ] {
        // A spelling the parser leaves with no step proves nothing either.
        let model = model(command);
        assert_eq!(
            model
                .segments
                .last()
                .is_some_and(super::git_revision_read_creates_nothing),
            expected,
            "{command}"
        );
    }
}

/// The branch name is proven only while nothing of that name can appear
/// before git reads it. A step that plants a link under the name, or a
/// redirect that writes there, keeps the read under review.
#[test]
fn a_branch_name_another_step_can_create_keeps_review() {
    let root = fixture();
    let cwd = root.to_str().expect("the fixture path is text");
    for command in [
        "ln -s ../outside feat-token-refresh; git log -1 feat-token-refresh",
        "git log -1 feat/token-refresh > token-notes.txt",
    ] {
        assert_ne!(
            decision(command, cwd).split(' ').next(),
            Some("allow"),
            "{command} was allowed"
        );
    }
}

/// A step's operand is a ref name only where nothing of that name exists,
/// it holds no `rev:path` separator, and the step's grammar puts a revision
/// there. A path after `--`, a `diff --no-index` file and a name that exists
/// beside the session each stay a path.
#[test]
fn a_revision_operand_that_can_reach_a_file_is_not_a_ref_name() {
    let root = fixture();
    let cwd = root.to_str().expect("the fixture path is text");
    for (command, word) in [
        ("git log -1 secrets.md", "secrets.md"),
        ("git show secrets.md", "secrets.md"),
        ("git log -1 -- token-notes.md", "token-notes.md"),
        ("git diff main -- token-notes.md", "token-notes.md"),
        ("git diff --no-index token-a.md token-b.md", "token-a.md"),
        ("git show main:config/token.json", "main:config/token.json"),
        ("cat feat/token-refresh", "feat/token-refresh"),
    ] {
        let model = model(command);
        let segment = &model.segments[0];
        assert!(
            !super::segment_ref_word(&model, segment, word, Some(cwd)),
            "{command}: {word} read as a ref name"
        );
    }
    let command = "git log -1 feat/token-refresh";
    let model = model(command);
    assert!(super::segment_ref_word(
        &model,
        &model.segments[0],
        "feat/token-refresh",
        Some(cwd)
    ));
    assert!(!super::segment_ref_word(
        &model,
        &model.segments[0],
        "feat/token-refresh",
        None
    ));
}
