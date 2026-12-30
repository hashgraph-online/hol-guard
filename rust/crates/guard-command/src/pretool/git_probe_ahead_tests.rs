use super::super::{output_bounded, repository_inert, spawns, with_memo, Bounded, LISTING_LIMIT};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

/// A stand-in for Git that runs `body` with the query's words in `$*`.
fn stand_in(name: &str, body: &str) -> (PathBuf, Command) {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!("guard-ahead-{name}-{}", std::process::id()));
    std::fs::create_dir_all(root.join("hooks")).unwrap();
    // A folder others may write to is refused, whatever the caller's umask.
    for folder in [root.clone(), root.join("hooks")] {
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let root = root.canonicalize().unwrap();
    let binary = root.join("git");
    std::fs::write(&binary, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut base = Command::new(&binary);
    base.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&root);
    (root, base)
}

/// Each question answers only once the other one is under way too.
fn meeting(root_of: &str) -> String {
    format!(
        "case \"$*\" in\n\
         *ls-files*) mine=index other=paths ;;\n\
         *) mine=paths other=index ;;\n\
         esac\n\
         : > $mine\n\
         tries=0\n\
         while [ ! -e $other ]; do\n\
         tries=$((tries + 1)); [ $tries -gt 500 ] && exit 1; sleep 0.02\n\
         done\n\
         [ $mine = index ] && exit 0\n\
         printf '%s\\n' {root_of} {root_of} {root_of}/hooks/post-index-change"
    )
}

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

#[test]
fn the_index_and_the_repository_are_asked_about_side_by_side() {
    let (root, base) = stand_in("both", &meeting("\"$PWD\""));
    let status = words("status --short");
    with_memo(|| {
        let before = spawns();
        drop(super::ask(&base, "status", &status, soon()));
        assert_eq!(spawns() - before, 2);
        // The proof itself reads both answers and starts nothing more.
        assert_eq!(
            repository_inert(&base, "status", &status, soon()),
            Some(true)
        );
        assert_eq!(spawns() - before, 2);
    });
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn an_answer_asked_for_early_still_refuses() {
    let gitlink = "case \"$*\" in *ls-files*) printf '160000 0 0\\tsub\\0' ;; *) exit 1 ;; esac";
    let (root, base) = stand_in("gitlink", gitlink);
    let status = words("status --short");
    with_memo(|| {
        drop(super::ask(&base, "status", &status, soon()));
        assert_eq!(
            repository_inert(&base, "status", &status, soon()),
            Some(false)
        );
    });
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_question_cut_off_early_is_asked_again() {
    let (root, base) = stand_in("cut-off", "[ -e ready ] || exec sleep 30");
    let index = |deadline| {
        let mut query = super::super::index_listing(&base).unwrap();
        output_bounded(&mut query, deadline, LISTING_LIMIT)
    };
    with_memo(|| {
        let started = Instant::now();
        let short = started + Duration::from_millis(200);
        drop(super::ask(&base, "status", &words("status"), short));
        assert!(started.elapsed() < Duration::from_secs(20));
        std::fs::write(Path::new(&root).join("ready"), "").unwrap();
        let before = spawns();
        assert!(matches!(index(soon()), Bounded::Completed(..)));
        assert_eq!(spawns() - before, 1);
    });
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn nothing_is_asked_early_without_a_memo_or_for_another_read() {
    let (root, base) = stand_in("none", "exit 0");
    let before = spawns();
    drop(super::ask(&base, "status", &words("status"), soon()));
    with_memo(|| {
        drop(super::ask(&base, "log", &words("log -3"), soon()));
        drop(super::ask(
            &base,
            "status",
            &words("status"),
            Instant::now(),
        ));
    });
    assert_eq!(spawns(), before);
    std::fs::remove_dir_all(root).unwrap();
}
