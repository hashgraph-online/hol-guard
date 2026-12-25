//! The git outbox end to end (GSB-T090 to T097): a real `git push` from a
//! box client reaches the broker, which stages, classifies and either
//! replays it with the lent credential or holds it with a report the box's
//! git prints. Every remote is a bare repository in a temporary directory,
//! served either through the outbox's own name or by `git http-backend`
//! behind a TLS stand-in. Nothing leaves the loopback interface.

mod outbox_kit;
mod rig;

use std::io::Write;
use std::process::{Command, Stdio};

use guard_contracts::EffectChoiceV1;
use guard_egress_broker::{EffectRelease, PinnedRemote, Release, OUTBOX_HOST};
use outbox_kit::*;
use rig::*;

#[test]
fn a_fast_forward_push_goes_through_silently() {
    let fixture = Fixture::local();
    let new = fixture.commit("src/app.txt", "first change\n");
    let output = fixture.boxed(&["push", "-q", "origin", "main"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(fixture.remote_ref("main").as_deref(), Some(new.as_str()));
    assert_eq!(fixture.effects(), ["git.push.routine"]);
    assert!(fixture.outbox.held().is_empty());
}

#[test]
fn a_new_feature_branch_is_routine() {
    let fixture = Fixture::local();
    ok(&git_in(
        &fixture.work,
        &fixture.home,
        &["checkout", "-q", "-b", "feature/item"],
    ));
    let new = fixture.commit("src/item.txt", "item\n");
    let output = fixture.boxed(&["push", "-q", "origin", "feature/item"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        fixture.remote_ref("feature/item").as_deref(),
        Some(new.as_str())
    );
    assert_eq!(fixture.effects(), ["git.push.routine"]);
}

/// Push `args` and expect Guard to hold it as `class`, with the remote
/// left as it was.
fn assert_held(fixture: &Fixture, args: &[&str], class: &str) -> String {
    let before = fixture.remote_ref("main");
    let output = fixture.boxed(args);
    let text = stderr(&output);
    assert!(!output.status.success(), "push was not held: {text}");
    assert!(
        text.contains(&format!("held by Guard for approval ({class}")),
        "{text}"
    );
    assert_eq!(fixture.remote_ref("main"), before);
    assert_eq!(fixture.effects().last().copied(), Some(class));
    let held = fixture.outbox.held();
    let entry = held.iter().find(|h| h.class == class).expect("queued");
    entry.digest.clone()
}

#[test]
fn a_force_push_is_held_then_completed_after_authorization() {
    let fixture = Fixture::local();
    let first = fixture.commit("src/app.txt", "first\n");
    ok(&fixture.boxed(&["push", "-q", "origin", "main"]));
    assert_eq!(fixture.remote_ref("main").as_deref(), Some(first.as_str()));
    std::fs::write(fixture.work.join("src/app.txt"), "rewritten\n").unwrap();
    ok(&git_in(
        &fixture.work,
        &fixture.home,
        &["commit", "-q", "-a", "--amend", "-m", "rewritten"],
    ));
    let rewritten = fixture.head();
    let digest = assert_held(
        &fixture,
        &["push", "-q", "-f", "origin", "main"],
        "git.push.force",
    );
    // A retry before authorization gets the same answer and pushes nothing.
    let retry = fixture.boxed(&["push", "-q", "-f", "origin", "main"]);
    assert!(stderr(&retry).contains("held by Guard for approval (git.push.force"));
    assert_eq!(fixture.outbox.held().len(), 1);
    assert_eq!(
        fixture
            .rig
            .broker
            .complete(&fixture.session, &digest)
            .map(|r| r.status),
        Some(200)
    );
    assert_eq!(
        fixture.remote_ref("main").as_deref(),
        Some(rewritten.as_str())
    );
    assert!(fixture.outbox.held().is_empty());
    assert_eq!(fixture.rig.broker.complete(&fixture.session, &digest), None);
    // The box's retry now finds the remote where the push left it.
    let after = fixture.boxed(&["push", "-q", "-f", "origin", "main"]);
    assert!(after.status.success(), "{}", stderr(&after));
}

/// GSB-T111, T116, T117: a held push records a review; Always allow on its
/// key releases the next push of that key without asking, and never covers
/// another class on the same remote and refs.
#[test]
fn an_always_allowed_effect_key_is_honored_and_covers_no_other_class() {
    let answers = std::sync::Arc::new(Answers::default());
    let fixture = Fixture::local_with(Some(answers.clone()));
    fixture.commit("src/app.txt", "first\n");
    ok(&fixture.boxed(&["push", "-q", "origin", "main"]));
    let amend = |text: &str| {
        std::fs::write(fixture.work.join("src/app.txt"), text).unwrap();
        ok(&git_in(
            &fixture.work,
            &fixture.home,
            &["commit", "-q", "-a", "--amend", "--allow-empty", "-m", text],
        ));
        fixture.head()
    };
    amend("first rewrite\n");
    let digest = assert_held(
        &fixture,
        &["push", "-q", "-f", "origin", "main"],
        "git.push.force",
    );
    let asked = answers.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].binding.class.as_str(), "git.push.force");
    assert_eq!(asked[0].binding.digest.as_str(), digest);
    assert_eq!(asked[0].preview.operation, "push");
    assert!(asked[0].preview.items[0].starts_with("refs/heads/main "));
    answers.answer(&asked[0], EffectChoiceV1::AlwaysAllow);
    assert_eq!(
        fixture
            .rig
            .broker
            .complete(&fixture.session, &digest)
            .map(|r| r.status),
        Some(200)
    );
    // The next force push of the same key goes on and asks nothing.
    let second = amend("second rewrite\n");
    let output = fixture.boxed(&["push", "-q", "-f", "origin", "main"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(fixture.remote_ref("main").as_deref(), Some(second.as_str()));
    assert_eq!(answers.asked().len(), 1);
    // A ref delete on the same remote and ref is another class: held, asked.
    assert_held(
        &fixture,
        &["push", "-q", "origin", ":main"],
        "git.push.delete-ref",
    );
    let asked = answers.asked();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[1].binding.class.as_str(), "git.push.delete-ref");
}

/// GSB-T111: Allow once is spent by the one effect digest it names.
#[test]
fn allow_once_is_spent_by_one_effect_digest() {
    let answers = std::sync::Arc::new(Answers::default());
    let fixture = Fixture::local_with(Some(answers.clone()));
    ok(&fixture.boxed(&["push", "-q", "origin", "main"]));
    ok(&git_in(&fixture.work, &fixture.home, &["tag", "v1"]));
    assert_held(&fixture, &["push", "-q", "origin", "v1"], "git.push.tag");
    let asked = answers.asked();
    answers.answer(&asked[0], EffectChoiceV1::AllowOnce);
    // The agent's retry is the same push, so the same digest: the answer
    // releases it, and is spent doing so.
    ok(&fixture.boxed(&["push", "-q", "origin", "v1"]));
    assert!(fixture.remote_ref("refs/tags/v1").is_some());
    assert_eq!(answers.release(&asked[0]), Release::Ask);
    assert_eq!(answers.asked().len(), 1);
}

/// GSB-T125: on an unattended host a held push nothing covers is refused. It
/// asks nobody, is never queued and leaves the remote as it was. An answer
/// saved for its digest still releases it.
#[test]
fn on_an_unattended_host_a_held_push_is_refused_unless_an_answer_covers_it() {
    let answers = std::sync::Arc::new(Answers::default());
    let fixture = Fixture::local_with(Some(answers.clone()));
    ok(&fixture.boxed(&["push", "-q", "origin", "main"]));
    ok(&git_in(&fixture.work, &fixture.home, &["tag", "v1"]));
    // Attended, the tag push is held and asked about: that gives its binding.
    assert_held(&fixture, &["push", "-q", "origin", "v1"], "git.push.tag");
    let asked = answers.asked();
    assert_eq!(asked.len(), 1);
    let queued = fixture.outbox.held().len();
    answers
        .unattended
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let output = fixture.boxed(&["push", "-q", "origin", "v1"]);
    let text = stderr(&output);
    assert!(!output.status.success(), "{text}");
    assert!(
        text.contains("blocked by Guard (git.push.tag") && text.contains("nobody approves"),
        "{text}"
    );
    // Nothing new is queued and nobody is asked.
    assert!(fixture.remote_ref("refs/tags/v1").is_none());
    assert_eq!(fixture.outbox.held().len(), queued);
    assert_eq!(answers.asked().len(), 1);
    // An answer saved ahead of time releases the same push.
    answers.answer(&asked[0], EffectChoiceV1::AllowOnce);
    ok(&fixture.boxed(&["push", "-q", "origin", "v1"]));
    assert!(fixture.remote_ref("refs/tags/v1").is_some());
}

#[test]
fn a_ref_delete_is_held() {
    let fixture = Fixture::local();
    ok(&git_in(
        &fixture.work,
        &fixture.home,
        &["checkout", "-q", "-b", "feature/gone"],
    ));
    fixture.commit("src/gone.txt", "gone\n");
    ok(&fixture.boxed(&["push", "-q", "origin", "feature/gone"]));
    let before = fixture.remote_ref("feature/gone");
    assert!(before.is_some());
    assert_held(
        &fixture,
        &["push", "-q", "origin", "--delete", "feature/gone"],
        "git.push.delete-ref",
    );
    assert_eq!(fixture.remote_ref("feature/gone"), before);
}

#[test]
fn a_tag_is_held() {
    let fixture = Fixture::local();
    ok(&git_in(&fixture.work, &fixture.home, &["tag", "v1.0.0"]));
    assert_held(
        &fixture,
        &["push", "-q", "origin", "v1.0.0"],
        "git.push.tag",
    );
    assert_eq!(fixture.remote_ref("refs/tags/v1.0.0"), None);
}

#[test]
fn a_protected_branch_is_held() {
    let fixture = Fixture::local();
    ok(&git_in(
        &fixture.work,
        &fixture.home,
        &["checkout", "-q", "-b", "release/next"],
    ));
    fixture.commit("src/release.txt", "release\n");
    assert_held(
        &fixture,
        &["push", "-q", "origin", "release/next"],
        "git.push.protected",
    );
}

#[test]
fn a_protected_pattern_spelled_as_a_full_ref_holds_its_branch() {
    let fixture = Fixture::local();
    ok(&git_in(
        &fixture.work,
        &fixture.home,
        &["checkout", "-q", "-b", "hotfix/one"],
    ));
    fixture.commit("src/hotfix.txt", "hotfix\n");
    assert_held(
        &fixture,
        &["push", "-q", "origin", "hotfix/one"],
        "git.push.protected",
    );
}

#[test]
fn a_push_the_full_queue_cannot_hold_is_refused_without_an_approval() {
    let fixture = Fixture::local();
    fixture.commit("src/release.txt", "release\n");
    // Sixteen held pushes fill the queue, one protected branch each.
    for n in 0..16 {
        let refspec = format!("HEAD:refs/heads/release/r{n}");
        let output = fixture.boxed(&["push", "-q", "origin", &refspec]);
        assert!(stderr(&output).contains("held by Guard for approval (git.push.protected"));
    }
    assert_eq!(fixture.outbox.held().len(), 16);
    let output = fixture.boxed(&["push", "-q", "origin", "HEAD:refs/heads/release/full"]);
    let text = stderr(&output);
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("too many pushes await approval"), "{text}");
    assert!(!text.contains("held by Guard for approval"), "{text}");
    assert_eq!(fixture.outbox.held().len(), 16);
    assert_eq!(fixture.remote_ref("release/full"), None);
}

#[test]
fn a_workflow_change_is_held() {
    let fixture = Fixture::local();
    fixture.commit(".github/workflows/ci.yml", "on: push\n");
    assert_held(
        &fixture,
        &["push", "-q", "origin", "main"],
        "git.push.workflow-change",
    );
}

#[test]
fn a_credential_file_is_held() {
    let fixture = Fixture::local();
    fixture.commit("config/.netrc", "machine example.test\n");
    assert_held(
        &fixture,
        &["push", "-q", "origin", "main"],
        "git.push.credential-file",
    );
}

#[test]
fn a_secret_literal_is_held() {
    let fixture = Fixture::local();
    fixture.commit("src/settings.txt", format!("value = {LITERAL}\n"));
    assert_held(
        &fixture,
        &["push", "-q", "origin", "main"],
        "git.push.secret-literal",
    );
}

#[test]
fn a_secret_literal_in_a_blob_that_is_not_utf8_is_held() {
    let fixture = Fixture::local();
    let mut body = format!("value = {LITERAL}\n").into_bytes();
    body.push(0xff);
    fixture.commit("src/settings.bin", body);
    assert_held(
        &fixture,
        &["push", "-q", "origin", "main"],
        "git.push.secret-literal",
    );
}

#[test]
fn a_secret_literal_in_a_commit_message_is_held() {
    let fixture = Fixture::local();
    let message = format!("value = {LITERAL}");
    ok(&git_in(
        &fixture.work,
        &fixture.home,
        &["commit", "-q", "--allow-empty", "-m", &message],
    ));
    assert_held(
        &fixture,
        &["push", "-q", "origin", "main"],
        "git.push.secret-literal",
    );
}

#[test]
fn a_lent_value_in_content_is_blocked_and_never_queued() {
    let fixture = Fixture::local();
    let before = fixture.remote_ref("main");
    fixture.commit("src/settings.txt", format!("value = {SECRET}\n"));
    let output = fixture.boxed(&["push", "-q", "origin", "main"]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("blocked by Guard (git.push.known-secret"));
    assert_eq!(fixture.remote_ref("main"), before);
    assert!(fixture.outbox.held().is_empty());
    assert_eq!(fixture.effects(), ["git.push.known-secret"]);
}

#[test]
fn a_wrapper_and_an_alias_get_the_same_class() {
    let fixture = Fixture::local();
    std::fs::write(fixture.work.join("src.txt"), "x\n").unwrap();
    fixture.commit(".github/workflows/release.yml", "on: push\n");
    ok(&git_in(
        &fixture.work,
        &fixture.home,
        &["config", "alias.ship", "push origin main"],
    ));
    assert_held(&fixture, &["ship"], "git.push.workflow-change");
    // A wrapper script that runs git for the agent.
    let script = fixture.root.join("ship.sh");
    std::fs::write(&script, "#!/bin/sh\nexec git \"$@\" push origin main\n").unwrap();
    let mut args: Vec<String> = Vec::new();
    for value in &fixture.box_config {
        args.push("-c".to_owned());
        args.push(value.clone());
    }
    let output = Command::new("sh")
        .arg(&script)
        .args(&args)
        .env_clear()
        .envs(std::env::var_os("SystemRoot").map(|folder| ("SystemRoot", folder)))
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &fixture.home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        // Git for Windows' own shell rewrites words that look like Unix paths
        // before it starts a program, the remote's name among them.
        .env("MSYS_NO_PATHCONV", "1")
        .env("MSYS2_ARG_CONV_EXCL", "*")
        .current_dir(&fixture.work)
        .output()
        .unwrap();
    assert!(
        stderr(&output).contains("held by Guard for approval (git.push.workflow-change"),
        "{output:?}"
    );
    // A client that is not git at all: the same ref update and pack, sent
    // by hand.
    let old = fixture.remote_ref("main").unwrap();
    let new = fixture.head();
    let pack = Command::new("git")
        .args(["pack-objects", "--stdout", "--revs", "-q"])
        .current_dir(&fixture.work)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(format!("{new}\n^{old}\n").as_bytes())?;
            child.wait_with_output()
        })
        .unwrap()
        .stdout;
    let line = format!("{old} {new} refs/heads/main\0report-status\n");
    let mut body = format!("{:04x}{line}0000", line.len() + 4).into_bytes();
    body.extend_from_slice(&pack);
    let id = PinnedRemote::local(&fixture.bare).unwrap().id;
    let (status, _, stream) = connect_to(
        &fixture.rig,
        &fixture.session,
        &format!("{OUTBOX_HOST}:443"),
    );
    assert_eq!(status, 200);
    let mut tls = box_tls(&fixture.rig, stream, OUTBOX_HOST);
    write!(
        tls,
        "POST /{id}.git/git-receive-pack HTTP/1.1\r\nHost: {OUTBOX_HOST}\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .unwrap();
    tls.write_all(&body).unwrap();
    tls.flush().unwrap();
    let (status, _, text) = read_response(&mut tls);
    assert_eq!(status, 200);
    assert!(
        text.contains("held by Guard for approval (git.push.workflow-change"),
        "{text}"
    );
    assert!(text.contains("X-Guard-Effect-Class: git.push.workflow-change"));
    assert_eq!(fixture.remote_ref("main").as_deref(), Some(old.as_str()));
}

#[test]
fn a_clone_and_fetch_go_through_the_outbox_name() {
    let fixture = Fixture::local();
    let url = format!(
        "https://{OUTBOX_HOST}/{}.git",
        PinnedRemote::local(&fixture.bare).unwrap().id
    );
    let output = fixture.boxed_in(&fixture.root, &["clone", "-q", &url, "cloned"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let cloned = ok(&git_in(
        &fixture.root.join("cloned"),
        &fixture.home,
        &["rev-parse", "HEAD"],
    ));
    assert_eq!(Some(cloned), fixture.remote_ref("main"));
    let fetch = fixture.boxed(&["fetch", "-q", "origin"]);
    assert!(fetch.status.success(), "{}", stderr(&fetch));
}

#[test]
fn an_unknown_outbox_repository_is_not_found() {
    let fixture = Fixture::local();
    let url = format!("https://{OUTBOX_HOST}/{}.git", "0".repeat(32));
    let output = fixture.boxed_in(&fixture.root, &["ls-remote", &url]);
    assert!(!output.status.success());
}

#[test]
fn a_local_push_the_audit_cannot_record_never_reaches_the_repository() {
    let fixture = Fixture::local();
    let before = fixture.remote_ref("main");
    fixture.commit("src/app.txt", "unrecorded change\n");
    fixture
        .rig
        .audit
        .1
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let output = fixture.boxed(&["push", "-q", "origin", "main"]);
    assert!(!output.status.success());
    assert_eq!(fixture.remote_ref("main"), before);
}
