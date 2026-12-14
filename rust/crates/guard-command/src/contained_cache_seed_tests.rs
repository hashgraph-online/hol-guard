use std::path::{Path, PathBuf};

use super::{session_caches, CACHE_DIRECTORY, SEEDS};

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

#[cfg(target_os = "macos")]
mod clones {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};

    use super::super::{directory, present, seed_from, within_entries, CACHE_DIRECTORY};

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

    #[test]
    fn a_session_gets_a_clone_of_each_host_cache_once() {
        let home = home("once");
        let tmp = session("once");
        assert_eq!(
            seed_from(&tmp, &home, SEEDS),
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
        assert!(seed_from(&tmp, &home, SEEDS).is_empty());
        assert_eq!(fs::read_to_string(&npm).unwrap(), "changed in the box");
        // No clone is left behind in the closed directory of sessions.
        let parent = tmp.parent().unwrap();
        assert!(!fs::read_dir(parent)
            .unwrap()
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().starts_with(".seed-")));
        fs::remove_dir_all(tmp).unwrap();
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
        assert_eq!(seed_from(&tmp, &home, SEEDS), ["npm/_cacache"]);
        fs::remove_dir_all(tmp.join(CACHE_DIRECTORY)).unwrap();
        // A run swaps a link in for the session's cache directory.
        let target = home.join("target");
        fs::create_dir_all(&target).unwrap();
        symlink(&target, tmp.join(CACHE_DIRECTORY)).unwrap();
        assert!(seed_from(&tmp, &home, SEEDS).is_empty());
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
        assert_eq!(seed_from(&tmp, &home, SEEDS), ["npm/_cacache", "pip"]);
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
