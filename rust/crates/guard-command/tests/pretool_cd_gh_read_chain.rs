#![cfg(unix)]
//! A `cd` into a directory followed by a GitHub CLI read and later reads, such
//! as `cd /tmp/x && gh api <job logs> > /tmp/x/j.log 2>&1; wc -l /tmp/x/j.log`,
//! reads and prints only. Writes, uploads, unproven relative operands and
//! sensitive reads keep their review.
use crate::git_helper_fixture as fixture;
use crate::pretool_git_session_ops::default_controls;
use fixture::{evaluate_pre_tool_envelope_with_context, FixtureCleanup};
use serde_json::json;
use std::path::{Path, PathBuf};

struct Layout {
    home: PathBuf,
    session: PathBuf,
    temporary: String,
    _cleanup: FixtureCleanup,
}

impl Drop for Layout {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.temporary);
    }
}

fn layout(name: &str) -> Layout {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-cd-gh-read-chain")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let session = home.join("work").join("session");
    std::fs::create_dir_all(&session).unwrap();
    let temporary = format!("/tmp/guard-cd-gh-{name}-{}", std::process::id());
    let _ = std::fs::remove_dir_all(&temporary);
    std::fs::create_dir_all(&temporary).unwrap();
    std::fs::write(Path::new(&temporary).join("README.md"), "notes\n").unwrap();
    Layout {
        home: home.canonicalize().unwrap(),
        session: session.canonicalize().unwrap(),
        temporary,
        _cleanup: cleanup,
    }
}

fn decide(layout: &Layout, command: &str) -> (String, String) {
    let controls = default_controls();
    let decision = evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        Some(&controls),
        None,
        layout.home.to_str(),
        layout.session.to_str(),
    );
    (decision.minimum_action, decision.reason_code)
}

#[test]
fn a_github_cli_read_after_cd_then_reads_is_allowed() {
    let layout = layout("allow");
    let t = &layout.temporary;
    let logs = "repos/example-org/sample-app/actions/jobs/1/logs";
    for command in [
        format!("cd {t} && gh api {logs}; ls"),
        format!("cd {t} && gh api {logs}; echo done"),
        format!("cd {t} && gh pr list; ls"),
        format!("cd {t} && gh api {logs} > {t}/j.log 2>&1; wc -l {t}/j.log"),
        format!("cd {t} && gh api {logs} > {t}/j.log; cat {t}/j.log"),
        format!("cd {t} && gh pr view 7 > {t}/j.log; wc -l {t}/j.log"),
        format!(
            "cd {t} && gh api {logs} > {t}/j.log 2>&1; wc -l {t}/j.log; \
             grep -nE 'error|panicked' {t}/j.log | head -20"
        ),
        format!("cd {t} && gh api {logs} > {t}/j.log; rg -n 'a|b' {t}/j.log"),
        format!("cd {t} && gh api {logs}; wc -l {t}/README.md"),
        format!("cd {t} && ls; wc -l {t}/absent.log"),
        format!("cd {} && gh api {logs}; ls", layout.session.display()),
    ] {
        let (action, reason) = decide(&layout, &command);
        assert_eq!(action, "allow", "{command}: {reason}");
    }
}

#[test]
fn a_cd_chain_that_writes_uploads_or_reads_secrets_keeps_its_review() {
    let layout = layout("review");
    let t = &layout.temporary;
    for command in [
        format!("cd {t} && gh api -F body=@notes.txt repos/o/r/issues; ls"),
        format!("cd {t} && gh api --input body.json repos/o/r/issues; ls"),
        format!("cd {t} && gh api -X DELETE repos/o/r/git/refs/heads/x; ls"),
        format!("cd {t} && gh api x > {t}/j.log; ln -s ~/.ssh/id_rsa {t}/k; cat {t}/k"),
        format!("cd {t} && gh api x > {t}/j.log; cat ~/.ssh/id_rsa"),
        format!("cd {t} && gh api x > {t}/j.log; grep -c foo {t}/j.log ~/.ssh/config"),
        format!("cd {t} && gh api x > {t}/j.log; grep -n a {t}/j.log | sh"),
        format!("cd {t} && gh api x > {t}/j.log; grep -n a {t}/j.log | tee out.txt"),
        format!("cd {t} && gh api x > {t}/j.log; cat {t}/j.log | xargs rm"),
        format!("cd {t} && gh api x; wc -l README.md"),
        format!("cd {t} && gh run view 1 --log; grep -n a {t}/missing.log"),
        format!("cd {t} && gh run view 1 --log-failed; grep -n a {t}/missing.log"),
        format!("cd {t} && gh api x > {t}/j.log; grep -e foo README.md"),
        format!("cd {t} && gh api x > {t}/j.log; grep -- -x README.md"),
        format!("cd {t} && git log -1 > {t}/j.log; wc -l {t}/j.log"),
        format!("cd {t} && curl -s https://example.test/a > {t}/j.log; wc -l {t}/j.log"),
    ] {
        let (action, reason) = decide(&layout, &command);
        assert_ne!(action, "allow", "{command}: {reason}");
    }
}
