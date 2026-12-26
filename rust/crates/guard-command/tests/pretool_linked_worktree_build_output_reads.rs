//! A linked worktree of the session's own repository holds the same build
//! output as the session's checkout: `.next`, `.nuxt`, `.turbo`. Reading it,
//! sizing it, or reading Next's build identifier is ordinary work, while a
//! sibling's hidden notes, an environment file and an unrelated checkout's
//! build output keep their review.

use std::path::Path;

use crate::pretool_home_layout_reads::{assert_decision, layout};

fn git(directory: &Path, arguments: &[&str]) {
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(directory)
        .args(["-c", "commit.gpgsign=false"])
        .args(arguments)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .unwrap();
    assert!(status.success(), "git {arguments:?}");
}

fn write(path: &Path, body: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, body).unwrap();
}

/// `org/app-portal` with a linked worktree `org/feature-cwv` whose build
/// output, hidden notes and environment file sit beside its sources, and an
/// unrelated `org/service-api` with build output of its own.
fn build_layout(name: &str) -> (crate::pretool_home_layout_reads::Layout, std::path::PathBuf) {
    let layout = layout(name);
    let repository = layout.org.join("app-portal");
    let linked = layout.org.join("feature-cwv");
    git(
        &repository,
        &[
            "worktree",
            "add",
            "--quiet",
            "-b",
            "cwv",
            linked.to_str().unwrap(),
        ],
    );
    for (path, body) in [
        (".next/BUILD_ID", "aB3_x-9QzK1\n"),
        (".next/build-manifest.json", "{\"pages\":{}}\n"),
        (".next/static/chunks/main.js", "console.log(1)\n"),
        (".next/server/app/page.js", "module.exports = {}\n"),
        (".nuxt/nuxt.d.ts", "export {}\n"),
        (".turbo/turbo-build.log", "build ok\n"),
        (".svelte-kit/ambient.d.ts", "export {}\n"),
        (".private/notes.md", "notes\n"),
        (".next/.private/notes.md", "notes\n"),
        (".cache/.next/build-manifest.json", "{}\n"),
        (".next/server/.env.production", "MODE=prod\n"),
    ] {
        write(&linked.join(path), body);
    }
    write(
        &layout.org.join("service-api/.next/build-manifest.json"),
        "{}\n",
    );
    (layout, repository)
}

#[test]
fn build_output_of_a_linked_worktree_is_readable() {
    let (layout, cwd) = build_layout("allowed");
    let linked = layout.org.join("feature-cwv");
    let linked = linked.display();
    for command in [
        format!("cat {linked}/.next/BUILD_ID"),
        format!(
            "ls {linked}/.next/BUILD_ID 2>/dev/null && cat {linked}/.next/BUILD_ID || echo NO_BUILD_ID"
        ),
        format!("du -sh {linked}/.next/static/chunks/"),
        format!("wc -c {linked}/.next/static/chunks/main.js"),
        "cat ../feature-cwv/.next/build-manifest.json".to_owned(),
        "head -20 ../feature-cwv/.next/server/app/page.js".to_owned(),
        "cat ../feature-cwv/.nuxt/nuxt.d.ts ../feature-cwv/.svelte-kit/ambient.d.ts".to_owned(),
        "du -sh ../feature-cwv/.next".to_owned(),
        "du -sh ../feature-cwv/.next ../feature-cwv/.turbo".to_owned(),
        "head -3 ~/Code/org/feature-cwv/.next/build-manifest.json".to_owned(),
        // The session's own checkout and an unrelated sibling: a size
        // summary prints no more than a listing of the same directory.
        "du -sh .git".to_owned(),
        "du -sh ../service-api/.next".to_owned(),
    ] {
        assert_decision(&cwd, &layout.home, &command, true);
    }
    // A linked worktree directly under the home directory.
    let outer = layout.home.join("review-worktree");
    git(
        &cwd,
        &[
            "worktree",
            "add",
            "--quiet",
            "-b",
            "outer",
            outer.to_str().unwrap(),
        ],
    );
    write(&outer.join(".next/BUILD_ID"), "aB3_x-9QzK1\n");
    write(&outer.join(".next/build-manifest.json"), "{}\n");
    let shown = outer.display();
    for command in [
        format!("cat {shown}/.next/BUILD_ID"),
        format!("du -sh {shown}/.next {shown}/src"),
        "head -20 ../../../review-worktree/.next/build-manifest.json".to_owned(),
    ] {
        assert_decision(&cwd, &layout.home, &command, true);
    }
}

#[test]
fn other_hidden_content_near_a_linked_worktree_keeps_its_review() {
    let (layout, cwd) = build_layout("reviewed");
    for command in [
        "cat ../feature-cwv/.private/notes.md",
        "cat ../feature-cwv/.next/.private/notes.md",
        "cat ../feature-cwv/.cache/.next/build-manifest.json",
        "cat ../feature-cwv/.next/server/.env.production",
        "cat ../service-api/.next/build-manifest.json",
        "du -sh -H ../feature-cwv/.next",
    ] {
        assert_decision(&cwd, &layout.home, command, false);
    }
    // A build identifier holding anything but one word is no build identifier.
    write(
        &layout.org.join("feature-cwv/.next/BUILD_ID"),
        "KEY=fixture-value\n",
    );
    assert_decision(
        &cwd,
        &layout.home,
        "cat ../feature-cwv/.next/BUILD_ID",
        false,
    );
    // A copied `.git` file does not make a directory a worktree of the
    // session's repository.
    let forged = layout.org.join("forged-checkout");
    write(&forged.join(".next/build-manifest.json"), "{}\n");
    std::fs::copy(layout.org.join("feature-cwv/.git"), forged.join(".git")).unwrap();
    assert_decision(
        &cwd,
        &layout.home,
        "cat ../forged-checkout/.next/build-manifest.json",
        false,
    );
}

/// `du -sh` walks the whole tree to add it up, and prints the full path of
/// any directory it cannot open. A size summary is admitted only when every
/// directory below can be opened, so no error names a nested entry.
#[cfg(unix)]
#[test]
fn size_summary_over_an_unreadable_nested_directory_keeps_its_review() {
    use std::os::unix::fs::PermissionsExt;

    // Root opens a directory whose mode is 0o000, so `du` run as root would
    // print no error either, and the size summary is rightly admitted.
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let (layout, cwd) = build_layout("unreadable");
    let private = layout.org.join("service-api/.next/cache/private-name");
    std::fs::create_dir_all(&private).unwrap();
    assert_decision(&cwd, &layout.home, "du -sh ../service-api/.next", true);
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o000)).unwrap();
    let held = std::panic::catch_unwind(|| {
        assert_decision(&cwd, &layout.home, "du -sh ../service-api/.next", false);
    });
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o755)).unwrap();
    held.unwrap();
}
