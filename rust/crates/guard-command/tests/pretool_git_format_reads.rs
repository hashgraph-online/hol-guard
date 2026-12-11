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
        Some(&github_controls("default")),
        None,
        home.to_str(),
        repository.to_str(),
    );
    (result.decision, result.reason_code)
}

#[test]
fn formatted_ref_and_history_listings_are_quiet_and_program_atoms_stay_reviewed() {
    let root = std::env::temp_dir().join(format!("guard-git-format-reads-{}", std::process::id()));
    let home = root.join("home");
    let repository = root.join("repository");
    let _cleanup = FixtureCleanup(root.clone());
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&repository).unwrap();
    assert!(std::process::Command::new("git")
        .args(["init", "--quiet"])
        .arg(&repository)
        .status()
        .unwrap()
        .success());
    // A custom format only chooses which fields a listing prints. Atoms that
    // start a program (signature checks, describe) keep the listing reviewed.
    for (command, expected) in [
        ("git branch --format='%(refname:short)'", "allow"),
        (
            "git branch -a --format='%(refname:short) %(upstream:short)'",
            "allow",
        ),
        ("git branch --format '%(refname:short)'", "allow"),
        ("git tag -l --format='%(refname:short)' 'v*'", "allow"),
        ("git tag --list --format '%(refname:short)'", "allow"),
        (
            "git tag -l --format='%(refname:short)%09%(creatordate:short)' --sort=-creatordate",
            "allow",
        ),
        ("git rev-list --format='%h %s' -3 HEAD", "allow"),
        ("git rev-list --pretty=oneline -3 HEAD", "allow"),
        ("git shortlog -sn --format='%an' HEAD", "allow"),
        ("git branch --format='%(describe)'", "review"),
        ("git tag -l --format='%(signature)'", "review"),
        (
            "git tag --list --format='%(refname:short) %(describe)'",
            "review",
        ),
        ("git rev-list --format=%GK -3 HEAD", "review"),
        ("git shortlog -sn --format=%G? HEAD", "review"),
        ("git rev-list --format=%+GK -3 HEAD", "review"),
        ("git shortlog --format=%+GK HEAD", "review"),
        ("git rev-list '--pretty=format:% GS' -3 HEAD", "review"),
        ("git tag --format='%(refname:short)' v9.9.9", "review"),
        ("git rev-list --format= -3 HEAD", "review"),
        // An unquoted glob can expand to a file named like a format option,
        // and the proof sees the words without their quotes, so a format
        // holding a pattern character keeps its review.
        ("git rev-list --format=%* -3 HEAD", "review"),
        ("git shortlog --format=%h? HEAD", "review"),
        ("git rev-list --format=%[GK] -3 HEAD", "review"),
        ("git branch --format=*", "review"),
        ("git rev-list '--format=* %h %s' -3 HEAD", "review"),
    ] {
        for harness in ["cursor", "claude-code", "codex", "omp"] {
            let (decision, reason_code) = decide(harness, command, &home, &repository);
            if expected == "allow" {
                assert_eq!(decision, "allow", "{harness} {command} => {reason_code}");
            } else {
                // The envelope reports a held review as a deny carrying a
                // review reason (claude-code routes it to containment), never
                // as a hard block.
                assert_eq!(decision, "deny", "{harness} {command}");
                assert!(
                    matches!(
                        reason_code.as_str(),
                        "native_command_review_required" | "native_workspace_containment_required"
                    ),
                    "{harness} {command} => {reason_code}"
                );
            }
        }
    }
}
