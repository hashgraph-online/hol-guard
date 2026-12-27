#![cfg(unix)]
//! Agents search diffs for quoted routes with a bracket class that holds
//! every quote character: `grep -nE "['\"\`]/(api|docs)/" README.md | head`.
//! Inside double quotes `\`` is a literal backtick and `\$` a literal dollar,
//! so the shell substitutes nothing and the class reaches `grep` quoted.
use crate::git_helper_fixture as fixture;
use crate::pretool_git_session_ops::default_controls;
use fixture::{evaluate_pre_tool_envelope_with_context, FixtureCleanup};
use serde_json::json;
use std::path::Path;

fn decide(home: &Path, cwd: &Path, command: &str) -> (String, String) {
    let controls = default_controls();
    let decision = evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        Some(&controls),
        None,
        home.to_str(),
        cwd.to_str(),
    );
    (decision.minimum_action, decision.reason_code)
}

#[test]
fn an_escaped_backtick_or_dollar_in_a_quoted_class_stays_a_plain_search() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-escaped-substitution-class")
        .join(std::process::id().to_string());
    let _ = std::fs::remove_dir_all(&root);
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let home = home.canonicalize().unwrap();
    let session = home.join("work").join("session");
    std::fs::create_dir_all(&session).unwrap();
    fixture::git(&home, &session, &["init", "--quiet"]);
    fixture::git(
        &home,
        &session,
        &["config", "user.email", "fixture@example.test"],
    );
    fixture::git(&home, &session, &["config", "user.name", "fixture"]);
    std::fs::write(session.join("README.md"), "# fixture\n").unwrap();
    std::fs::create_dir_all(session.join("src")).unwrap();
    std::fs::write(session.join("src").join("routes.ts"), "export {};\n").unwrap();
    fixture::git(&home, &session, &["add", "-A"]);
    fixture::git(&home, &session, &["commit", "--quiet", "-m", "fixture"]);
    std::fs::write(session.join(".env.$a"), "FIXTURE=1\n").unwrap();

    for command in [
        "grep -nE \"[\\`]x\" README.md",
        "grep -nE \"[\\$]x\" README.md",
        "grep -nE \"['\\\"\\`]/(api|docs)/[A-Za-z]\" README.md | head -n 3",
        "grep -nE \"['\\\"\\`]/(api|docs)/[A-Za-z]\" README.md | grep -vE '^x' | head -n 60",
        "git diff HEAD -- src | grep -E \"^\\+\" | grep -nE \"['\\\"\\`]/(api|docs)/[A-Za-z]\" | grep -vE \"^\\+\\+\\+\" | head -n 60",
        "grep -rnE \"[\\`\\$]x\" src | head -n 3",
    ] {
        let (action, reason) = decide(&home, &session, command);
        assert_eq!(
            (action.as_str(), reason.as_str()),
            ("allow", "native_exact_safe_command"),
            "{command}"
        );
    }

    // An unescaped backtick or `$(` still runs a command, so those stay out.
    for command in [
        "grep -nE \"[`id`]x\" README.md",
        "grep -nE \"[$(id)]x\" README.md",
        // The unquoted glob `.env."[\$]"*` shares its parser spelling with the
        // quoted pattern, so it must still read as a glob over the workspace.
        "grep -e \".\" -e \".env.[\\$]*\" -e .env.\"[\\$]\"* README.md",
    ] {
        let (action, _) = decide(&home, &session, command);
        assert_ne!(action, "allow", "{command}");
    }
}
