#![cfg(unix)]

use crate::git_helper_fixture as fixture;

use fixture::{evaluate_with_node, git_github_controls, FixtureCleanup};
use serde_json::json;

const HOME_TEXT: &str = "writes to a path under the home folder";

fn evaluate(root: &std::path::Path, command: &str) -> guard_contracts::PreToolResultV1 {
    evaluate_with_node(
        "zcode",
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&git_github_controls("default", "default")),
        root,
        root.join("project").to_str(),
    )
}

#[test]
fn a_plain_redirect_into_the_home_folder_is_reviewed_like_its_absolute_path() {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "guard-home-redirect-plain-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(root.join("project")).unwrap();
    let _cleanup = FixtureCleanup(root.clone());

    // The same writes spelled with an absolute path already review. The home
    // spelling blocked with no approval left to give.
    for command in [
        "echo x >> ~/notes.txt",
        "gh pr view 12 --json state > ~/pr.json",
        "gh pr view 12 --json state > $HOME/pr.json",
        "gh pr view 12 --json state > ${HOME}/reports/pr.json",
        "for x in a; do gh pr view 12 > ~/out.json; done",
        "git status && echo x >> ~/work/notes.md",
        "echo x > \"$HOME/notes.txt\"",
        "gh pr view 12 --json state > \"${HOME}/pr.json\"",
    ] {
        let result = evaluate(&root, command);
        assert_eq!(
            result.minimum_action, "review",
            "{command}: {}",
            result.reason
        );
        assert_ne!(
            result.reason_code, "native_command_extension_evaluation_failed",
            "{command}"
        );
        assert!(
            !result.reason.contains(HOME_TEXT),
            "{command}: {}",
            result.reason
        );
    }
}

#[test]
fn a_quoted_literal_redirect_target_is_reviewed_not_blocked() {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "guard-home-redirect-quoted-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(root.join("project")).unwrap();
    let _cleanup = FixtureCleanup(root.clone());

    // The shell opens the same file for both spellings. The quoted one
    // blocked with no approval left to give.
    for (quoted, bare) in [
        (
            "gh pr view 12 --json state > \"./pr.json\"",
            "gh pr view 12 --json state > ./pr.json",
        ),
        (
            "for x in a; do gh pr view 12 > 'out.json'; done",
            "for x in a; do gh pr view 12 > out.json; done",
        ),
        (
            "git status && echo x >> \"notes/today.md\"",
            "git status && echo x >> notes/today.md",
        ),
    ] {
        let quoted_result = evaluate(&root, quoted);
        let bare_result = evaluate(&root, bare);
        assert_ne!(
            quoted_result.reason_code, "native_command_extension_evaluation_failed",
            "{quoted}: {}",
            quoted_result.reason
        );
        // The parser models a bare target, so a write it proves safe can be
        // allowed outright. The quoted spelling reaches at least an approvable
        // review, and never a looser action than the bare one.
        let (quoted_action, bare_action) = (
            quoted_result.minimum_action.as_str(),
            bare_result.minimum_action.as_str(),
        );
        assert!(
            quoted_action == "review" || quoted_action == bare_action,
            "{quoted}: {quoted_action} vs {bare_action}"
        );
        assert!(
            bare_action == "allow" || quoted_action != "allow",
            "{quoted}: {quoted_action} vs {bare_action}"
        );
    }

    // Quotes keep `~` literal and `$` literal inside single quotes, and a
    // computed name is still not a path Guard can read.
    for command in [
        "for x in a; do gh pr view 12 > '$HOME/pr.json'; done",
        "for x in a; do gh pr view 12 > \"$OUT\"; done",
        "for x in a; do gh pr view 12 > \"$(cat name)\"; done",
        "for x in a; do gh pr view 12 > \"a b.json\"; done",
    ] {
        let result = evaluate(&root, command);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason
        );
    }
}

#[test]
fn a_redirect_into_the_home_folder_stays_blocked_and_says_why() {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "guard-home-redirect-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(root.join("project")).unwrap();
    let _cleanup = FixtureCleanup(root.clone());

    // Startup files, hidden harness and credential folders, the folders the
    // system launches programs from and credential names keep the block,
    // quoted or not.
    for command in [
        "echo x >> ~/.zshrc",
        "for x in a; do gh pr view 12 > ~/.claude/out.json; done",
        "git status && echo x >> ~/.profile",
        "echo x > ~/Library/LaunchAgents/example.plist",
        "echo x > ~/bin/tool",
        "echo x > ~/work/../.zshrc",
        "echo x > ~/credentials.json",
        "echo x >> ~/notes.txt && echo y >> ~/.zshrc",
    ] {
        let result = evaluate(&root, command);
        assert_eq!(
            result.minimum_action, "block",
            "{command}: {}",
            result.reason
        );
        assert_eq!(
            result.reason_code, "native_command_extension_evaluation_failed",
            "{command}"
        );
        assert!(
            result.reason.contains(HOME_TEXT),
            "{command}: {}",
            result.reason
        );
        assert!(
            !result.reason.contains("script"),
            "{command}: {}",
            result.reason
        );
    }

    // A `$HOME` startup file is never read as a plain home target. Another
    // screen already holds it for review, and it never runs unasked.
    for command in [
        "echo x >> $HOME/.bashrc",
        "echo x >> ${HOME}/.zshrc",
        "echo x > \"$HOME/.zshrc\"",
    ] {
        let result = evaluate(&root, command);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason
        );
    }

    let result = evaluate(&root, "echo x >> notes.txt");
    assert!(!result.reason.contains(HOME_TEXT), "{}", result.reason);

    // A command that cannot be matched with its output in the project keeps
    // that reason: the home folder is not what stopped it. Quoted text that
    // only looks like a redirect is not one either.
    let mut independent = 0;
    for program in [
        "bash ./missing.sh",
        "eval \"$CMD\"",
        "xargs sh -c 'echo x' < list.txt",
    ] {
        let baseline = evaluate(&root, &format!("{program} > out.log"));
        if baseline.reason_code != "native_command_extension_evaluation_failed" {
            continue;
        }
        independent += 1;
        for command in [
            format!("{program} > ~/out.log"),
            format!("{program} '> ~/notes.txt' > out.log"),
        ] {
            let result = evaluate(&root, &command);
            assert_eq!(
                result.reason_code, baseline.reason_code,
                "{command}: {}",
                result.reason
            );
            assert!(
                !result.reason.contains(HOME_TEXT),
                "{command}: {}",
                result.reason
            );
        }
    }
    assert!(independent > 0, "no command failed evaluation on its own");

    // A quoted `~` is a literal folder name the shell never expands.
    for command in ["echo x > '~/notes.txt'", "echo x > \"~/notes.txt\""] {
        let result = evaluate(&root, command);
        assert!(
            !result.reason.contains(HOME_TEXT),
            "{command}: {}",
            result.reason
        );
    }

    // The rest of the target stays in the probe, so a substitution that fails
    // on its own keeps the reason it gets inside the project.
    let baseline = evaluate(&root, "echo x > ./$(./missing.sh)");
    if baseline.reason_code == "native_command_extension_evaluation_failed" {
        let result = evaluate(&root, "echo x > ~/$(./missing.sh)");
        assert_eq!(result.reason, baseline.reason);
    }
}

const VARIABLE_TEXT: &str = "starts with a shell variable";

#[test]
fn a_redirect_into_a_variable_path_stays_blocked_and_says_why() {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "guard-variable-redirect-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(root.join("project")).unwrap();
    let _cleanup = FixtureCleanup(root.clone());

    // The temporary folder is an ordinary one, so these are asked about.
    for command in [
        "gh pr view 12 --json state > \"$TMPDIR/pr.json\"",
        "gh pr view 12 --json state > $TMPDIR/pr.json",
        "for x in a; do gh pr view 12 > \"$TMPDIR/out.json\"; done",
    ] {
        let result = evaluate(&root, command);
        assert_eq!(
            result.minimum_action, "review",
            "{command}: {}",
            result.reason
        );
    }

    // Nothing in these says which folder the variable holds.
    for command in [
        "gh pr view 12 --json state > \"${OUT_DIR}/pr.json\"",
        "gh pr view 12 --json state > \"$OUT_DIR/pr.json\"",
        "for x in a; do gh pr view 12 > \"$OUT_DIR/out.json\"; done",
        "gh pr view 12 --json state > \"${OUT_DIR}.json\"",
    ] {
        let result = evaluate(&root, command);
        assert_eq!(
            result.minimum_action, "block",
            "{command}: {}",
            result.reason
        );
        assert_eq!(
            result.reason_code, "native_command_extension_evaluation_failed",
            "{command}"
        );
        assert!(
            result.reason.contains(VARIABLE_TEXT),
            "{command}: {}",
            result.reason
        );
        assert!(
            !result.reason.contains("script"),
            "{command}: {}",
            result.reason
        );
    }

    // A home target keeps its own explanation, and a single-quoted `$` is a
    // literal folder name, not a variable.
    let result = evaluate(&root, "echo x >> ~/.zshrc");
    assert!(result.reason.contains(HOME_TEXT), "{}", result.reason);
    assert!(!result.reason.contains(VARIABLE_TEXT), "{}", result.reason);
    let result = evaluate(&root, "echo x > '$TMPDIR/notes.txt'");
    assert!(!result.reason.contains(VARIABLE_TEXT), "{}", result.reason);

    // A command that cannot be matched with its output in the project keeps
    // that reason: the variable is not what stopped it.
    let baseline = evaluate(&root, "bash ./missing.sh > out.log");
    if baseline.reason_code == "native_command_extension_evaluation_failed" {
        let result = evaluate(&root, "bash ./missing.sh > \"$TMPDIR/out.log\"");
        assert_eq!(result.reason, baseline.reason);
    }
}
