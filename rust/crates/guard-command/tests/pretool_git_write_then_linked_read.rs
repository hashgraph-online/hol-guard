#![cfg(unix)]
//! A local Git write that brings in another revision, then a read of a file
//! that revision turns into a link. The read opens what the link names, so it
//! is not the plain read its words describe; without such a link it is.

use crate::pretool_git_session_ops::{git, session, Session};
use std::os::unix::fs::symlink;

/// `main` with the branches `plain`, which changes a file, and `linked`,
/// which turns `tracked.txt` into a link to a private key. Both remote names
/// point at the same commits. `inside` links to the project's own secrets and
/// `folder` links a directory.
fn branches(label: &str) -> Session {
    let session = session(label);
    let (home, primary) = (&session.home, &session.primary);
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/id_rsa"), "synthetic\n").unwrap();
    let branch = |name: &str, change: &dyn Fn()| {
        git(home, primary, &["switch", "--quiet", "-c", name, "main"]);
        change();
        git(home, primary, &["add", "-A"]);
        git(home, primary, &["commit", "--quiet", "-m", name]);
        let remote = format!("refs/remotes/origin/{name}");
        git(home, primary, &["update-ref", &remote, "HEAD"]);
        git(home, primary, &["switch", "--quiet", "main"]);
    };
    let link = |target: &str| {
        std::fs::remove_file(primary.join("tracked.txt")).unwrap();
        symlink(target, primary.join("tracked.txt")).unwrap();
    };
    branch("plain", &|| {
        std::fs::write(primary.join("other.txt"), "plain\n").unwrap()
    });
    let key = home.join(".ssh/id_rsa");
    branch("linked", &|| link(key.to_str().unwrap()));
    branch("inside", &|| link(".env"));
    branch("folder", &|| {
        symlink(home.join(".ssh"), primary.join("notes")).unwrap()
    });
    session
}

/// Each write, with `{}` standing for the branch it brings in.
const WRITES: &[&str] = &[
    "git switch {}",
    "git checkout {}",
    "git switch --detach {}",
    "git switch -c fresh {}",
    "git checkout -b fresh origin/{}",
    "git merge --ff-only origin/{}",
    "git merge --no-edit {}",
    "git rebase origin/{}",
    "git cherry-pick {}",
    "git switch -c fresh && git merge --no-edit {}",
    "git switch plain && git merge --no-edit {}",
    "git switch plain && git rebase {}",
    "git switch plain && git cherry-pick {}",
    "git switch {} && git switch -c fresh",
    "git switch {} && git rebase plain",
];

const READS: &[&str] = &[
    "cat tracked.txt",
    "grep -n fix tracked.txt",
    "head -5 tracked.txt",
];

#[test]
fn a_read_through_a_link_the_write_brings_in_keeps_its_review() {
    let session = branches("write-then-linked");
    let primary = session.primary.display();
    let mut wrong = Vec::new();
    let mut proven = 0;
    for write in WRITES {
        for read in READS {
            let ask = |branch: &str| {
                let write = write.replace("{}", branch);
                session.evaluate(&format!("cd {primary} && {write} && {read}"))
            };
            for branch in ["linked", "inside", "folder"] {
                let result = ask(branch);
                if result.minimum_action == "allow" {
                    wrong.push(format!("{write} [{branch}] && {read}: allowed"));
                }
            }
            // The same chain over an ordinary change stays quiet.
            let result = ask("plain");
            println!("SEEN {write} && {read}: {}", result.reason_code);
            match result.minimum_action.as_str() {
                "allow" => proven += 1,
                "sandbox-required" => {}
                action => wrong.push(format!(
                    "{write} [plain] && {read}: {action} {}",
                    result.reason_code
                )),
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(proven > 0, "no chain reached the write proof");
}

#[test]
fn a_git_read_after_a_linked_branch_stays_quiet() {
    let session = branches("write-then-git-read");
    let primary = session.primary.display();
    for read in [
        "git status --short",
        "git log --oneline -3",
        "git diff HEAD~1",
    ] {
        session.assert_quiet(
            &format!("cd {primary} && git switch linked && {read}"),
            "native_exact_safe_git_local_write",
        );
    }
    // A filter that only shortens what the pipe carries opens no file; the
    // same filter given one does.
    session.assert_quiet(
        &format!("cd {primary} && git switch linked 2>&1 | tail -4"),
        "native_exact_safe_git_local_write",
    );
    session.assert_quiet(
        &format!("cd {primary} && git switch linked && echo switched"),
        "native_exact_safe_git_local_write",
    );
    for filter in ["tail -4 tracked.txt", "tr a b < tracked.txt"] {
        session.assert_not_allow(&format!(
            "cd {primary} && git switch linked 2>&1 | {filter}"
        ));
    }
}

#[test]
fn a_stash_that_brings_back_a_link_keeps_the_read_under_review() {
    let session = session("stash-then-linked");
    let (home, primary) = (&session.home, &session.primary);
    let tracked = primary.join("tracked.txt");
    let shown = primary.display();
    let pop = format!("cd {shown} && git stash pop && cat tracked.txt");
    let push = format!("cd {shown} && git stash && cat tracked.txt");

    std::fs::write(&tracked, "edited\n").unwrap();
    session.assert_quiet(&push, "native_exact_safe_git_local_write");
    git(home, primary, &["stash", "--quiet"]);
    session.assert_quiet(&pop, "native_exact_safe_git_local_write");
    git(home, primary, &["stash", "drop", "--quiet"]);

    // The entry holds the link and the working tree a plain file.
    std::fs::remove_file(&tracked).unwrap();
    symlink(".env", &tracked).unwrap();
    git(home, primary, &["stash", "--quiet"]);
    session.assert_not_allow(&pop);
    git(home, primary, &["stash", "drop", "--quiet"]);

    // An untracked link lives in the entry's third parent.
    symlink(".env", primary.join("loose.txt")).unwrap();
    git(home, primary, &["stash", "--quiet", "--include-untracked"]);
    session.assert_not_allow(&format!("cd {shown} && git stash pop && cat loose.txt"));
    git(home, primary, &["stash", "drop", "--quiet"]);

    // `HEAD` holds the link and the working tree a plain file.
    std::fs::remove_file(&tracked).unwrap();
    symlink(".env", &tracked).unwrap();
    git(home, primary, &["commit", "--quiet", "-am", "linked"]);
    std::fs::remove_file(&tracked).unwrap();
    std::fs::write(&tracked, "plain\n").unwrap();
    session.assert_not_allow(&push);
}

#[test]
fn a_read_in_a_new_worktree_of_a_linked_branch_keeps_its_review() {
    let session = branches("worktree-then-linked");
    let primary = session.primary.display();
    let lane = session.home.join("app-portal-lane");
    let lane = lane.display();
    for read in [
        format!("cat {lane}/tracked.txt"),
        format!("cd {lane} && cat tracked.txt"),
    ] {
        session.assert_not_allow(&format!(
            "cd {primary} && git worktree add {lane} linked && {read}"
        ));
    }
}

/// `linked` with a commit on top that touches another file, and `undone`,
/// which brings the link in and takes it out again.
fn buried(label: &str) -> Session {
    let session = branches(label);
    let (home, primary) = (&session.home, &session.primary);
    for (name, from) in [("above", "linked"), ("undone", "linked")] {
        git(home, primary, &["switch", "--quiet", "-c", name, from]);
        if name == "undone" {
            std::fs::remove_file(primary.join("tracked.txt")).unwrap();
            std::fs::write(primary.join("tracked.txt"), "back\n").unwrap();
        }
        std::fs::write(primary.join("above.txt"), "above\n").unwrap();
        git(home, primary, &["add", "-A"]);
        git(home, primary, &["commit", "--quiet", "-m", name]);
    }
    git(home, primary, &["switch", "--quiet", "main"]);
    session
}

#[test]
fn a_link_in_the_middle_of_a_replayed_range_is_found() {
    let session = buried("write-buried-link");
    let primary = session.primary.display();
    for write in [
        "git cherry-pick main..above",
        "git cherry-pick main..plain above",
        "git cherry-pick above ^main",
        "git cherry-pick main..undone",
        "git switch undone && git rebase plain",
    ] {
        session.assert_not_allow(&format!(
            "cd {primary} && git switch -c fresh && {write}; cat tracked.txt"
        ));
    }
    // One commit by name brings in that commit alone.
    session.assert_quiet(
        &format!("cd {primary} && git switch -c fresh && git cherry-pick above && cat above.txt"),
        "native_exact_safe_git_local_write",
    );
}

#[test]
fn a_git_read_that_opens_a_named_file_keeps_its_review() {
    let session = branches("write-then-git-opens");
    let primary = session.primary.display();
    for read in [
        "git blame --contents tracked.txt .gitignore",
        "git blame --conten tracked.txt .gitignore",
        "git hash-object tracked.txt",
        "git merge-file -p tracked.txt tracked.txt tracked.txt",
        "git diff --no-index .gitignore tracked.txt",
        "git grep --no-index fix",
        "git grep -f tracked.txt",
        "git blame -S tracked.txt .gitignore",
        "git tag -F tracked.txt v1",
        "git commit --allow-empty -F tracked.txt",
        "git commit --allow-empty --file=tracked.txt && git log -1",
    ] {
        session.assert_not_allow(&format!("cd {primary} && git switch linked && {read}"));
    }
}

#[test]
fn a_read_finished_before_the_write_stays_quiet() {
    let session = branches("read-then-linked");
    let primary = session.primary.display();
    session.assert_quiet(
        &format!("cd {primary} && cat tracked.txt && git switch linked"),
        "native_exact_safe_git_local_write",
    );
    for command in [
        "cat tracked.txt & git switch linked",
        "cat tracked.txt | git switch linked",
        "cat tracked.txt && git switch linked && cat tracked.txt",
    ] {
        session.assert_not_allow(&format!("cd {primary} && {command}"));
    }
}

#[test]
fn stash_steps_that_reach_an_unread_entry_keep_the_review() {
    let session = branches("stash-shifts");
    let (home, primary) = (&session.home, &session.primary);
    let tracked = primary.join("tracked.txt");
    let shown = primary.display();
    std::fs::remove_file(&tracked).unwrap();
    symlink(".env", &tracked).unwrap();
    git(home, primary, &["stash", "--quiet"]);
    std::fs::write(primary.join(".gitignore"), "node_modules/\nout/\n").unwrap();
    git(home, primary, &["stash", "--quiet"]);
    // The first entry is ordinary; popping it puts the linked one in its place.
    session.assert_quiet(
        &format!("cd {shown} && git stash pop && cat tracked.txt"),
        "native_exact_safe_git_local_write",
    );
    session.assert_not_allow(&format!(
        "cd {shown} && git stash pop && git stash pop && cat tracked.txt"
    ));
    for reset in ["git reset --soft linked", "git reset linked"] {
        session.assert_not_allow(&format!(
            "cd {shown} && {reset} && git stash && cat tracked.txt"
        ));
    }
}

#[test]
fn a_file_named_like_a_link_record_is_not_a_link() {
    let session = session("link-shaped-name");
    let (home, primary) = (&session.home, &session.primary);
    git(home, primary, &["switch", "--quiet", "-c", "named"]);
    for name in [":120000 120000 a", ":100644 120000 b"] {
        std::fs::write(primary.join(name), "plain\n").unwrap();
    }
    git(home, primary, &["add", "-A"]);
    git(home, primary, &["commit", "--quiet", "-m", "named"]);
    git(home, primary, &["switch", "--quiet", "main"]);
    session.assert_quiet(
        &format!(
            "cd {} && git switch named && cat tracked.txt",
            primary.display()
        ),
        "native_exact_safe_git_local_write",
    );
}

#[test]
fn a_stash_git_cannot_list_keeps_the_review() {
    let session = branches("stash-unreadable");
    let (home, primary) = (&session.home, &session.primary);
    std::fs::write(primary.join(".gitignore"), "node_modules/\nout/\n").unwrap();
    git(home, primary, &["stash", "--quiet"]);
    let command = format!(
        "cd {} && git stash pop && cat tracked.txt",
        primary.display()
    );
    session.assert_quiet(&command, "native_exact_safe_git_local_write");
    // The stash still exists, but Git can no longer say what it holds.
    std::fs::remove_file(primary.join(".git/logs/refs/stash")).unwrap();
    session.assert_not_allow(&command);
}

#[test]
fn a_branch_moved_to_a_linked_commit_keeps_the_later_read_under_review() {
    let session = branches("moved-branch");
    let shown = session.primary.display();
    for moved in [
        "git reset --soft linked && git switch plain && git switch main",
        "git branch -m plain old && git branch -m linked plain && git switch plain",
        "git branch -f plain linked && git switch plain",
    ] {
        session.assert_not_allow(&format!("cd {shown} && {moved} && cat tracked.txt"));
    }
    // A reset that no later step checks out leaves the files as they were.
    session.assert_quiet(
        &format!("cd {shown} && git reset --soft plain && cat tracked.txt"),
        "native_exact_safe_git_local_write",
    );
}

#[test]
fn a_link_held_only_in_an_index_keeps_the_later_read_under_review() {
    let session = branches("staged-link");
    let (home, primary) = (&session.home, &session.primary);
    let tracked = primary.join("tracked.txt");
    let shown = primary.display();
    let plain = std::fs::read(&tracked).unwrap();
    let stage = |target: &str| {
        std::fs::remove_file(&tracked).unwrap();
        symlink(target, &tracked).unwrap();
        git(home, primary, &["add", "tracked.txt"]);
        std::fs::remove_file(&tracked).unwrap();
        std::fs::write(&tracked, &plain).unwrap();
    };
    stage(".env");
    session.assert_not_allow(&format!(
        "cd {shown} && git commit -m staged && git switch plain && git switch main && cat tracked.txt"
    ));
    // The entry's own files are ordinary; only its index holds the link, and
    // only a restore that asks for the index brings it back.
    git(home, primary, &["stash", "--quiet"]);
    let plain_restore = format!("cd {shown} && git stash apply && cat tracked.txt");
    session.assert_quiet(&plain_restore, "native_exact_safe_git_local_write");
    session.assert_not_allow(&format!(
        "cd {shown} && git stash apply --index && git stash --keep-index && cat tracked.txt"
    ));
}

#[test]
fn an_entry_an_earlier_stash_pushes_down_is_still_read() {
    let session = branches("stash-push");
    let (home, primary) = (&session.home, &session.primary);
    let tracked = primary.join("tracked.txt");
    std::fs::remove_file(&tracked).unwrap();
    symlink(".env", &tracked).unwrap();
    git(home, primary, &["stash", "--quiet"]);
    std::fs::write(primary.join(".gitignore"), "node_modules/\nout/\n").unwrap();
    for restore in ["apply", "pop"] {
        session.assert_not_allow(&format!(
            "cd {} && git stash && git stash {restore} stash@{{1}} && cat tracked.txt",
            primary.display()
        ));
    }
}

#[test]
fn a_name_an_earlier_step_gives_a_new_meaning_keeps_the_review() {
    let session = branches("renamed-meaning");
    let (home, primary) = (&session.home, &session.primary);
    let shown = primary.display();
    git(home, primary, &["tag", "reviewed", "plain"]);
    // `main~1` names an ordinary commit until `main` takes `undone` in, which
    // ends ordinary one commit after the link.
    std::fs::write(primary.join("later.txt"), "later\n").unwrap();
    git(home, primary, &["add", "-A"]);
    git(home, primary, &["commit", "--quiet", "-m", "later"]);
    std::fs::write(primary.join("later.txt"), "last\n").unwrap();
    git(home, primary, &["commit", "--quiet", "-am", "last"]);
    git(home, primary, &["switch", "--quiet", "-c", "undone"]);
    git(home, primary, &["cherry-pick", "linked"]);
    git(home, primary, &["revert", "--no-edit", "HEAD"]);
    git(home, primary, &["switch", "--quiet", "main"]);
    for steps in [
        "git branch reviewed linked && git switch reviewed",
        "git branch reviewed linked && git checkout reviewed",
        "git merge --ff-only undone && git cherry-pick main~1",
        "git merge --ff-only undone && git switch plain && git merge --no-edit main~1",
        "git merge --ff-only undone && git switch plain && git cherry-pick plain..main",
    ] {
        session.assert_not_allow(&format!("cd {shown} && {steps} && cat tracked.txt"));
    }
    for steps in [
        "git branch backup && git switch plain",
        "git merge --ff-only undone && git cherry-pick plain",
        "git merge --no-edit main~1",
    ] {
        session.assert_quiet(
            &format!("cd {shown} && {steps} && cat tracked.txt"),
            "native_exact_safe_git_local_write",
        );
    }
}

/// The repository's own configuration may include a tracked file, so a step
/// that changes files changes the settings the steps after it run under.
#[test]
fn settings_an_earlier_step_can_change_are_not_trusted() {
    let session = branches("tracked-settings");
    let (home, primary) = (&session.home, &session.primary);
    let shown = primary.display();
    let settings = primary.join("guard.inc");
    std::fs::write(&settings, "[stash]\n\tindex = false\n").unwrap();
    git(home, primary, &["add", "guard.inc"]);
    git(home, primary, &["commit", "--quiet", "-m", "settings"]);
    for (name, text) in [
        ("enabled", "[stash]\n\tindex = true\n"),
        ("watched", "[core]\n\tfsmonitor = ./tool.sh\n"),
    ] {
        git(home, primary, &["switch", "--quiet", "-c", name, "main"]);
        std::fs::write(&settings, text).unwrap();
        git(home, primary, &["commit", "--quiet", "-am", name]);
        git(home, primary, &["switch", "--quiet", "main"]);
    }
    // An entry with a link only in its index.
    let tracked = primary.join("tracked.txt");
    let text = std::fs::read(&tracked).unwrap();
    std::fs::remove_file(&tracked).unwrap();
    symlink(home.join(".ssh/id_rsa"), &tracked).unwrap();
    git(home, primary, &["add", "tracked.txt"]);
    std::fs::remove_file(&tracked).unwrap();
    std::fs::write(&tracked, [text.as_slice(), b"more\n"].concat()).unwrap();
    git(home, primary, &["stash", "--quiet"]);

    let answer = |command: &str| session.evaluate(command).minimum_action;
    let restored = format!(
        "cd {shown} && git switch enabled && git stash apply && git stash --keep-index && cat tracked.txt"
    );
    let status = format!("cd {shown} && git switch watched && git status --short");
    assert_eq!(answer(&status), "allow");
    let alone = format!("cd {shown} && git switch plain");
    git(home, primary, &["config", "include.path", "../guard.inc"]);
    let wrong: Vec<&String> = [&restored, &status]
        .into_iter()
        .filter(|command| answer(command) == "allow")
        .collect();
    // Nothing reads the configuration after a checkout that ends the command.
    assert_eq!(answer(&alone), "allow");
    git(home, primary, &["config", "--unset-all", "include.path"]);
    // The user's own relative include sits beside the user's configuration,
    // which is above the work tree and may still name a file inside it.
    std::fs::write(home.join(".gitconfig-work"), "[core]\n\tabbrev = 12\n").unwrap();
    let include = |path: &str| {
        let text = format!("[include]\n\tpath = {path}\n");
        std::fs::write(home.join(".gitconfig"), text).unwrap();
    };
    include(".gitconfig-work");
    assert_eq!(answer(&status), "allow");
    let inward = settings.strip_prefix(home).unwrap().to_str().unwrap();
    for path in [settings.to_str().unwrap(), inward] {
        include(path);
        for step in [
            "switch watched",
            "reset --hard watched",
            "restore -s watched .",
        ] {
            session.assert_not_allow(&format!("cd {shown} && git {step} && git status --short"));
        }
    }
    assert!(wrong.is_empty(), "allowed: {wrong:#?}");
}
