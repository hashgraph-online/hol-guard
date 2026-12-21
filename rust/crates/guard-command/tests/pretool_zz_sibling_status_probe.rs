#![cfg(unix)]

use crate::pretool_sibling_sequence_reads::{decide_stamped, space};

fn run(args: &[&str], dir: &std::path::Path) {
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("HOME", std::env::temp_dir())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?}");
}

#[test]
fn zz_probe_report() {
    let (space, _cleanup) = space("zz-probe");
    run(&space.project, &["commit", "--allow-empty", "-m", "init", "--quiet"]);
    run(&space.sibling, &["commit", "--allow-empty", "-m", "init", "--quiet"]);
    let linked = space.home.join("code/audit-checkout");
    run(
        &space.project,
        &["worktree", "add", "--quiet", linked.to_str().unwrap(), "-b", "audit/logs"],
    );
    std::fs::write(linked.join("NOTES.md"), "note\n").unwrap();
    let mut report = String::new();
    for command in [
        "git -C ~/code/service-api status --short",
        "git -C ~/code/service-api status --short --branch",
        "git -C ~/code/audit-checkout status --short --branch",
        "git log --oneline -1; git -C ~/code/service-api status --short",
        "git log --oneline -1; git -C ~/code/example-tools status --short",
        "ls && git log --oneline -1; git -C ~/code/example-tools status --short",
        "cat ~/code/service-api/README.md && git log --oneline -1; git -C ~/code/service-api status --short",
        "ls ~/code/service-api && git log --oneline -1; git -C ~/code/service-api status --short",
        "cat ~/code/example-tools/RELEASE.md && git log --oneline -1; git -C ~/code/example-tools status --short",
        "cat ~/code/example-tools/RELEASE.md; git -C ~/code/example-tools status --short",
        "rg --files ~/code/audit-checkout",
        "rg --files -g 'AGENTS.md' ~/code/audit-checkout",
        "rg --files -g 'AGENTS.md' -g '*' ~/code/audit-checkout",
        "rg --files -g 'AGENTS.md' -g '*' ~/code/service-api",
        "rg --files -g 'AGENTS.md' ~/code/audit-checkout | head -80 && git -C ~/code/audit-checkout status --short --branch",
        "rg --files -g 'AGENTS.md' -g '*' ~/code/audit-checkout | head -80 && git -C ~/code/audit-checkout status --short --branch",
        "rg --files -g 'AGENTS.md' ~/code/service-api | head -80 && git -C ~/code/service-api status --short --branch",
        "ls ~/code/audit-checkout && git -C ~/code/audit-checkout status --short --branch",
        "cat ~/code/audit-checkout/NOTES.md && git -C ~/code/audit-checkout status --short --branch",
        "ls ~/code/service-api && git -C ~/code/service-api status --short --branch",
    ] {
        let result = decide_stamped(&space, "claude-code", command);
        report.push_str(&format!(
            "{} | {} | {} | {}\n",
            result.minimum_action, result.decision, result.reason_code, command
        ));
    }
    panic!("REPORT\n{report}");
}
