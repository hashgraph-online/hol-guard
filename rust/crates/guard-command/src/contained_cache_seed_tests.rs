use std::path::{Path, PathBuf};

use super::{could_install, session_caches, wanted, CACHE_DIRECTORY, SEEDS};

#[test]
fn every_seeded_cache_is_one_a_session_run_selects() {
    let tmp = Path::new("/session");
    let caches: Vec<PathBuf> = session_caches(tmp)
        .into_iter()
        .map(|(_, path)| path)
        .collect();
    for (key, path) in session_caches(tmp) {
        assert!(path.starts_with(tmp.join(CACHE_DIRECTORY)), "{key}");
    }
    for (relative, host) in SEEDS {
        let seeded = tmp.join(CACHE_DIRECTORY).join(relative);
        assert!(
            caches
                .iter()
                .any(|cache| seeded.starts_with(cache) && cache != &tmp.join(CACHE_DIRECTORY)),
            "{relative}"
        );
        // Gradle's home keeps credentials beside its caches.
        assert!(!host.contains("gradle"), "{host}");
    }
}

#[test]
fn only_a_command_that_fetches_asks_for_a_cache() {
    let names = |command: &str| -> Vec<&str> {
        wanted(
            &["/bin/sh".into(), "-c".into(), command.into()],
            std::path::Path::new("/nonexistent"),
        )
        .into_iter()
        .map(|(relative, _)| relative)
        .collect()
    };
    for command in [
        "npm test",
        "npm run build && git add .",
        "make",
        "node scripts/build.js",
        "bash build.sh",
        "yarn test",
        "cat pip.conf",
    ] {
        assert!(names(command).is_empty(), "{command}");
    }
    assert_eq!(names("npm ci"), ["npm/_cacache"]);
    assert_eq!(names("cd web && npm --silent install"), ["npm/_cacache"]);
    assert_eq!(names("npx prettier --check ."), ["npm/_cacache"]);
    assert_eq!(names("yarn"), ["yarn"]);
    assert_eq!(names("pnpm install"), ["pnpm-store"]);
    assert_eq!(names(".venv/bin/python -m pip install -e ."), ["pip"]);
    assert_eq!(names("uv sync"), ["uv"]);
}

#[test]
fn only_a_run_of_plain_tools_could_not_install() {
    let could = |command: &str| could_install(&["/bin/sh".into(), "-c".into(), command.into()]);
    for command in [
        "ls",
        "git status && git log --oneline -3 2>&1 | head -5",
        "grep -rn 'a|b;c' src | sort | uniq -c",
        "cd web && cat package.json",
        "for f in *.rs; do wc -l \"$f\"; done",
        "LANG=C /usr/bin/find . -name '*.py' &>/dev/null",
        "sed -n 1,20p notes.txt > out.txt",
    ] {
        assert!(!could(command), "{command}");
    }
    for command in [
        "npm test",
        "make",
        "just build",
        "bash build.sh",
        "./ls",
        "scripts/setup",
        "python3 -c 'print(1)'",
        "node build.js",
        "ls && ./install.sh",
        "echo \"$(pip install x)\"",
        "find . -name '*.sh' -exec sh {} ;",
        "some-unknown-tool",
        "xargs npm ci < list",
    ] {
        assert!(could(command), "{command}");
    }
}

#[cfg(target_os = "macos")]
mod clones {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};

    use super::super::{
        directory, place, present, seed_from, subdirectory, within_entries, CACHE_DIRECTORY,
    };

    const SEEDS: &[(&str, &str)] = &[("npm/_cacache", "npm-cache"), ("pip", "pip-cache")];

    /// A home on the session's volume. The temporary directory itself is
    /// secret-classed as a whole, so the fixture home lives in the build tree.
    fn home(name: &str) -> PathBuf {
        let home = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/guard-cache-seed-tests")
            .join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        for (_, host) in SEEDS {
            fs::create_dir_all(home.join(host).join("index")).unwrap();
            fs::write(home.join(host).join("index/entry"), host).unwrap();
        }
        home.canonicalize().unwrap()
    }

    fn session(name: &str) -> PathBuf {
        let session = format!("cache-seed-{name}-{}", std::process::id());
        crate::contained_session_tmp::create("claude-code", &session).unwrap()
    }

    /// A run that fetches with every manager, with no spare ready.
    fn clone(tmp: &Path, home: &Path) -> Vec<&'static str> {
        seed_from(tmp, home, &home.join("no-guard-home"), SEEDS, (true, SEEDS))
    }

    #[test]
    fn a_session_gets_a_clone_of_each_host_cache_once() {
        let home = home("once");
        let tmp = session("once");
        assert_eq!(
            clone(&tmp, &home),
            ["npm/_cacache", "pip"],
            "both caches seed the first run"
        );
        let cache = tmp.join(CACHE_DIRECTORY);
        let npm = cache.join("npm/_cacache/index/entry");
        assert_eq!(fs::read_to_string(&npm).unwrap(), "npm-cache");
        // A write in the box's copy never reaches the host cache.
        fs::write(&npm, "changed in the box").unwrap();
        let host = home.join("npm-cache/index/entry");
        assert_eq!(fs::read_to_string(host).unwrap(), "npm-cache");
        // The session keeps what it has: a later run seeds nothing.
        assert!(clone(&tmp, &home).is_empty());
        assert_eq!(fs::read_to_string(&npm).unwrap(), "changed in the box");
        fs::remove_dir_all(tmp).unwrap();
        fs::remove_dir_all(home).unwrap();
    }

    /// The staging clone is made beside the session, so cleanup is checked in
    /// a parent this test owns alone rather than the shared one other tests
    /// stage in.
    #[test]
    fn a_placed_or_failed_clone_leaves_no_staging_directory() {
        let home = home("staging");
        let parent = home.join("sessions");
        fs::create_dir_all(parent.join("session")).unwrap();
        let parent_fd = directory(None, &parent).unwrap();
        let session_fd = directory(Some(&parent_fd), Path::new("session")).unwrap();
        let cache_fd = subdirectory(&session_fd, CACHE_DIRECTORY).unwrap();
        let staged = || {
            fs::read_dir(&parent)
                .unwrap()
                .flatten()
                .filter(|entry| entry.file_name().to_string_lossy().starts_with(".seed-"))
                .count()
        };
        assert!(place(
            &parent_fd,
            &cache_fd,
            Path::new("pip"),
            &home.join("pip-cache")
        ));
        assert_eq!(staged(), 0);
        assert!(!place(
            &parent_fd,
            &cache_fd,
            Path::new("gone"),
            &home.join("missing")
        ));
        assert_eq!(staged(), 0);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn a_linked_host_cache_or_a_swapped_session_cache_seeds_nothing() {
        let home = home("links");
        // The host's pip cache is a link to somewhere else.
        let elsewhere = home.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::remove_dir_all(home.join("pip-cache")).unwrap();
        symlink(&elsewhere, home.join("pip-cache")).unwrap();
        let tmp = session("links");
        assert_eq!(clone(&tmp, &home), ["npm/_cacache"]);
        fs::remove_dir_all(tmp.join(CACHE_DIRECTORY)).unwrap();
        // A run swaps a link in for the session's cache directory.
        let target = home.join("target");
        fs::create_dir_all(&target).unwrap();
        symlink(&target, tmp.join(CACHE_DIRECTORY)).unwrap();
        assert!(clone(&tmp, &home).is_empty());
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
        fs::remove_dir_all(tmp).unwrap();
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn a_cache_the_session_has_is_seen_before_the_host_cache_is_walked() {
        let home = home("present");
        let tmp = session("present");
        let cache = tmp.join(CACHE_DIRECTORY);
        fs::create_dir_all(&cache).unwrap();
        let cache_fd = directory(None, &cache).unwrap();
        assert!(!present(&cache_fd, Path::new("npm/_cacache")));
        assert!(!present(&cache_fd, Path::new("pip")));
        assert_eq!(clone(&tmp, &home), ["npm/_cacache", "pip"]);
        assert!(present(&cache_fd, Path::new("npm/_cacache")));
        assert!(present(&cache_fd, Path::new("pip")));
        fs::remove_dir_all(tmp).unwrap();
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn a_cache_with_too_many_entries_is_not_cloned() {
        let home = home("entries");
        let cache = home.join("npm-cache");
        // `index` and `index/entry` are two entries.
        assert!(within_entries(&cache, 2));
        assert!(!within_entries(&cache, 1));
        fs::remove_dir_all(home).unwrap();
    }
}

#[test]
fn an_npx_of_an_installed_tool_names_no_cache() {
    let project = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(project.path().join("node_modules/.bin")).unwrap();
    std::fs::write(project.path().join("node_modules/.bin/tsc"), "").unwrap();
    let fetches = |command: &str| !wanted(&[command.into()], project.path()).is_empty();
    assert!(!fetches("npx tsc --noEmit"));
    assert!(!fetches("npx --no-install tsc"));
    assert!(fetches("npx eslint ."));
    assert!(fetches("npx -p typescript@5 tsc"));
    assert!(fetches("npx tsc && npm ci"));
}

/// The command the sink runs is a shell and its text.
#[test]
fn a_shell_run_is_read_by_its_text_for_both_answers() {
    let project = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(project.path().join("node_modules/.bin")).unwrap();
    std::fs::write(project.path().join("node_modules/.bin/tsc"), "").unwrap();
    let argv = |text: &str| ["/bin/sh".to_owned(), "-c".to_owned(), text.to_owned()];
    assert!(wanted(&argv("npx tsc"), project.path()).is_empty());
    assert!(!wanted(&argv("npx eslint ."), project.path()).is_empty());
    assert!(!wanted(&argv("npx tsc && npm ci"), project.path()).is_empty());
    assert!(could_install(&argv("npm ci")));
    assert!(!could_install(&argv("ls")));
}
