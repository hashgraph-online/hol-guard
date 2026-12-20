use super::*;

fn always(_: &Path) -> bool {
    true
}

fn cache() -> PathBuf {
    PathBuf::from("/cache")
}

#[test]
fn a_node_or_go_install_grants_the_install_above_its_bin() {
    for tool in ["node", "go"] {
        let bin = cache().join(tool).join("1.2.3").join("x64").join("bin");
        assert_eq!(
            install_root(&bin, &cache(), always),
            Some(cache().join(tool).join("1.2.3").join("x64")),
            "{tool}"
        );
    }
}

#[test]
fn nothing_else_in_the_cache_is_granted() {
    for relative in [
        "Python/3.12.1/x64/bin",
        "Ruby/3.3.0/x64/bin",
        "node/1.2.3/x64/lib",
        "node/1.2.3/x64/bin/extra",
        "node/1.2.3/bin",
        "node/x64/bin",
        "node",
        "node/1.2.3/x64",
    ] {
        assert_eq!(
            install_root(&cache().join(relative), &cache(), always),
            None,
            "{relative}"
        );
    }
    assert_eq!(
        install_root(Path::new("/elsewhere/node/1.2.3/x64/bin"), &cache(), always),
        None
    );
}

#[test]
fn an_unsealed_directory_on_the_way_down_grants_nothing() {
    let bin = cache().join("node/1.2.3/x64/bin");
    for open in ["node", "node/1.2.3", "node/1.2.3/x64"] {
        let open = cache().join(open);
        assert_eq!(
            install_root(&bin, &cache(), |directory| directory != open),
            None,
            "{}",
            open.display()
        );
    }
}

mod open_directories {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn caller() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    fn file(directory: &Path, name: &str, mode: u32) {
        let path = directory.join(name);
        std::fs::write(&path, b"x").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_directory_holding_only_trusted_files_is_sealed() {
        let directory = tempfile::tempdir().unwrap();
        file(directory.path(), "tool", 0o755);
        symlink("tool", directory.path().join("alias")).unwrap();
        assert!(contents_sealed(directory.path(), caller()));
    }

    #[test]
    fn a_file_another_account_could_have_written_refuses_the_directory() {
        let directory = tempfile::tempdir().unwrap();
        file(directory.path(), "tool", 0o755);
        file(directory.path(), "planted", 0o777);
        assert!(!contents_sealed(directory.path(), caller()));
        let directory = tempfile::tempdir().unwrap();
        file(directory.path(), "grouped", 0o775);
        assert!(!contents_sealed(directory.path(), caller()));
    }

    #[test]
    fn an_entry_owned_by_someone_else_refuses_the_directory() {
        if caller() == 0 {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        file(directory.path(), "tool", 0o755);
        assert!(!contents_sealed(directory.path(), caller() + 1));
    }

    #[test]
    fn an_unreadable_directory_is_refused() {
        assert!(!contents_sealed(
            Path::new("/nonexistent-open-directory"),
            caller()
        ));
    }

    #[test]
    fn a_link_into_the_cache_grants_that_install_only() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let bin = cache.join("go/1.2.3/x64/bin");
        std::fs::create_dir_all(&bin).unwrap();
        file(&bin, "go", 0o755);
        let system = root.path().join("usr-bin");
        std::fs::create_dir_all(&system).unwrap();
        symlink(bin.join("go"), system.join("go")).unwrap();
        let cache = cache.canonicalize().unwrap();
        assert_eq!(
            linked_installs(&system, &cache, always),
            vec![cache.join("go/1.2.3/x64")]
        );
        // A link that leaves the cache grants nothing.
        let elsewhere = root.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        file(&elsewhere, "node", 0o755);
        symlink(elsewhere.join("node"), system.join("node")).unwrap();
        assert_eq!(linked_installs(&system, &cache, always).len(), 1);
    }
}
