use super::*;
use std::collections::BTreeMap;
use std::path::PathBuf;

const LIBRARY: &str = "/usr/lib/synthetic-arch/libsynthetic.so.1";

fn folder(uid: u32, mode: u32) -> Entry {
    Entry {
        directory: true,
        file: false,
        uid,
        mode,
    }
}

fn tree(path: &str) -> BTreeMap<PathBuf, Entry> {
    let mut entries: BTreeMap<PathBuf, Entry> = Path::new(path)
        .ancestors()
        .skip(1)
        .map(|dir| (dir.to_path_buf(), folder(0, 0o40755)))
        .collect();
    let file = Entry {
        directory: false,
        file: true,
        uid: 0,
        mode: 0o100644,
    };
    entries.insert(PathBuf::from(path), file);
    entries
}

fn accepted(path: &str, entries: &BTreeMap<PathBuf, Entry>) -> bool {
    only_root_places(Path::new(path), |name| entries.get(name).copied())
}

#[test]
fn a_library_that_only_root_could_place_is_accepted() {
    assert!(accepted(LIBRARY, &tree(LIBRARY)));
}

#[test]
fn a_file_or_folder_a_user_could_change_is_refused() {
    let change = |name: &str, edit: fn(&mut Entry)| {
        let mut entries = tree(LIBRARY);
        edit(entries.get_mut(Path::new(name)).unwrap());
        !accepted(LIBRARY, &entries)
    };
    for name in [LIBRARY, "/usr/lib/synthetic-arch", "/usr", "/"] {
        assert!(change(name, |entry| entry.uid = 1000), "{name}");
        assert!(change(name, |entry| entry.mode |= 0o020), "{name}");
        assert!(change(name, |entry| entry.mode |= 0o002), "{name}");
    }
    assert!(change(LIBRARY, |entry| entry.mode &= !0o004));
    assert!(change(LIBRARY, |entry| entry.file = false));
    assert!(change("/usr/lib", |entry| entry.directory = false));
}

#[test]
fn a_root_file_outside_the_system_folders_is_refused() {
    for path in [
        "/etc/synthetic.conf",
        "/usr/libexec-like/x",
        "/home/a/lib.so",
    ] {
        assert!(!accepted(path, &tree(path)), "{path}");
    }
}

#[test]
fn a_users_own_linked_file_is_not_granted() {
    let dir = std::env::temp_dir().join(format!("guard-system-links-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("a");
    std::fs::write(&file, b"synthetic").unwrap();
    assert!(grantable(&file, 1u64));
    assert!(!grantable(&file, 2u64));
    std::fs::remove_dir_all(&dir).unwrap();
}
