//! Each test names one thing the record of every file protects, in a tree of the test's own
//! account that stands in for a system folder of root.
use super::*;
use crate::restricted_linux_launch::paths::walk;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The entries one walk may visit, and those one subtree may hold.
const LIMIT: (usize, usize) = (60, 20);

struct Tree(#[allow(dead_code)] tempfile::TempDir, PathBuf);

impl Tree {
    /// `top/lib` holds the packages `one` and `two`, each with files and an inner folder.
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let top = directory.path().canonicalize().unwrap().join("top");
        let tree = Self(directory, top);
        for file in ["one/a.txt", "one/deep/b.txt", "two/c.txt", "two/deep/d.txt"] {
            tree.write(file);
        }
        for folder in [
            "",
            "lib",
            "lib/one",
            "lib/one/deep",
            "lib/two",
            "lib/two/deep",
        ] {
            tree.mode(&tree.1.join(folder), 0o755);
        }
        tree
    }

    fn lib(&self, name: &str) -> PathBuf {
        self.1.join("lib").join(name)
    }

    fn write(&self, name: &str) {
        let path = self.lib(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "synthetic").unwrap();
        self.mode(&path, 0o644);
    }

    fn mode(&self, path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn trust(&self) -> Trust {
        Trust {
            owner: nix::unistd::getuid().as_raw(),
            roots: vec![self.1.join("lib")],
            top: self.1.clone(),
        }
    }

    /// The folders granted whole and the files with a rule of their own, for a walk of `root`.
    fn plan(&self, trust: Trust, root: &Path, limit: (usize, usize)) -> (Vec<String>, Vec<String>) {
        let shared = Mutex::new(Shared {
            trust,
            ..Shared::default()
        });
        let deadline = Instant::now() + Duration::from_secs(20);
        let (grants, _) = walk(root, limit.0, deadline, 1, limit.1, &[], &shared).unwrap();
        let entry = |(path, device, inode): Grant| (path, (device, inode));
        let folders: BTreeMap<_, _> = shared
            .into_inner()
            .unwrap()
            .folders
            .into_iter()
            .map(entry)
            .collect();
        let granted: BTreeMap<_, _> = grants.into_iter().map(entry).collect();
        // What one rule for a folder opens is what the walk granted there, and nothing else.
        for folder in folders.keys() {
            for path in files(folder) {
                assert!(granted.contains_key(&path), "never granted: {path:?}");
            }
        }
        let rest = remaining(granted, &folders, &BTreeSet::new());
        let name = |path: &PathBuf| {
            let path = path.strip_prefix(&self.1).unwrap();
            path.display().to_string()
        };
        (
            folders.keys().map(name).collect(),
            rest.keys().map(name).collect(),
        )
    }

    fn planned(&self) -> (Vec<String>, Vec<String>) {
        self.plan(self.trust(), &self.1.join("lib"), LIMIT)
    }
}

/// Everything below `folder` that a program could open, found without the walk under test.
fn files(folder: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![folder.to_path_buf()];
    while let Some(folder) = pending.pop() {
        for entry in fs::read_dir(folder).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                pending.push(entry.path());
            } else if !kind.is_symlink() {
                found.push(entry.path());
            }
        }
    }
    found
}

/// `one` lost its single rule, and so did the folder above it; `two` kept its own.
fn only_two(planned: (Vec<String>, Vec<String>), rest: &[&str]) {
    assert_eq!(planned.0, ["lib/two"]);
    assert_eq!(planned.1, rest);
}

#[test]
fn a_folder_that_only_its_owner_can_change_needs_one_rule() {
    let tree = Tree::new();
    symlink("/etc/passwd", tree.lib("one/link")).unwrap();
    fs::create_dir(tree.lib("empty")).unwrap();
    tree.mode(&tree.lib("empty"), 0o755);
    assert_eq!(tree.planned(), (vec!["lib".to_owned()], vec![]));
}

#[test]
fn a_credential_keeps_every_folder_above_it_on_one_rule_for_each_file() {
    for name in [".env", ".npmrc", ".ssh/config", ".aws/credentials"] {
        let tree = Tree::new();
        tree.write(&format!("one/{name}"));
        let (folders, rest) = tree.planned();
        assert_eq!(folders, ["lib/one/deep", "lib/two"], "{name}");
        assert_eq!(rest, ["lib/one/a.txt"], "{name}");
    }
}

#[test]
fn a_file_with_a_second_name_is_not_granted_by_its_folder() {
    let tree = Tree::new();
    let outside = tree.1.join("outside");
    fs::write(&outside, "synthetic").unwrap();
    tree.mode(&outside, 0o644);
    fs::hard_link(&outside, tree.lib("one/deep/second")).unwrap();
    only_two(tree.planned(), &["lib/one/a.txt", "lib/one/deep/b.txt"]);
}

#[test]
fn what_another_account_can_write_is_granted_file_by_file() {
    for (name, mode) in [("one", 0o775), ("one", 0o757), ("one", 0o1777)] {
        let tree = Tree::new();
        tree.mode(&tree.lib(name), mode);
        // The inner folder can be replaced from the outer one, so it gets no rule either.
        only_two(tree.planned(), &["lib/one/a.txt", "lib/one/deep/b.txt"]);
    }
    for mode in [0o664, 0o646] {
        let tree = Tree::new();
        tree.mode(&tree.lib("one/a.txt"), mode);
        let (folders, rest) = tree.planned();
        assert_eq!(folders, ["lib/one/deep", "lib/two"]);
        assert_eq!(rest, ["lib/one/a.txt"]);
    }
}

#[test]
fn a_file_or_folder_of_another_account_is_granted_file_by_file() {
    let tree = Tree::new();
    let every = [
        "lib/one/a.txt",
        "lib/one/deep/b.txt",
        "lib/two/c.txt",
        "lib/two/deep/d.txt",
    ];
    let mut trust = tree.trust();
    trust.owner += 1;
    let planned = tree.plan(trust.clone(), &tree.1.join("lib"), LIMIT);
    assert_eq!(planned, (vec![], every.map(str::to_owned).to_vec()));

    // One file of another account in a folder that is sealed.
    let trust = tree.trust();
    let metadata = fs::metadata(tree.lib("one/deep")).unwrap();
    for (owner, mode, whole) in [
        (trust.owner, 0o644, true),
        (trust.owner + 1, 0o644, false),
        (trust.owner, 0o664, false),
    ] {
        let path = tree.1.join("lib");
        let mut tally = Tally::new(&trust, &path, &metadata, None, 1, (0, 0));
        tally.file(&trust, owner, mode);
        let mut folders = Vec::new();
        assert_eq!(tally.close(path, 1, &mut folders), whole);
        assert_eq!(folders.len(), usize::from(whole), "{owner} {mode:o}");
    }
}

#[test]
fn a_folder_above_that_another_account_can_change_seals_nothing() {
    let tree = Tree::new();
    tree.mode(&tree.1, 0o777);
    assert_eq!(tree.planned().0, Vec::<String>::new());
}

#[test]
fn a_dropped_subtree_is_not_granted_by_the_folder_above_it() {
    let tree = Tree::new();
    for index in 0..30 {
        tree.write(&format!("huge/part/{index}.dat"));
    }
    let (folders, rest) = tree.planned();
    assert_eq!(folders, ["lib/one", "lib/two"]);
    assert_eq!(rest, Vec::<String>::new());
}

#[test]
fn a_subtree_dropped_half_way_takes_its_folders_with_it() {
    let tree = Tree::new();
    for index in 0..15 {
        let part = format!("apart/part-{index:02}");
        tree.write(&format!("{part}/file.dat"));
        tree.mode(&tree.lib(&part), 0o755);
    }
    tree.mode(&tree.lib("apart"), 0o755);
    let lib = tree.1.join("lib");
    assert_eq!(tree.plan(tree.trust(), &lib, (60, 40)).0, ["lib"]);
    // The walk visits `apart` last. Its budget ends there after some of the folders are closed.
    let (folders, rest) = tree.plan(tree.trust(), &lib, (30, 40));
    assert_eq!(folders, ["lib/one", "lib/two"]);
    assert_eq!(rest, Vec::<String>::new());
}

#[test]
fn an_entry_that_is_no_plain_file_or_has_no_text_name_keeps_the_record_of_each_file() {
    let odd = std::ffi::OsStr::from_bytes(b"odd-\xff");
    for kind in ["pipe", "socket", "name"] {
        let tree = Tree::new();
        let deep = tree.lib("one/deep");
        let _socket = match kind {
            "pipe" => nix::unistd::mkfifo(
                &deep.join("pipe"),
                nix::sys::stat::Mode::from_bits_truncate(0o644),
            )
            .map(|()| None)
            .unwrap(),
            "socket" => Some(std::os::unix::net::UnixListener::bind(deep.join("s")).unwrap()),
            // macOS refuses such a name.
            _ if fs::write(deep.join(odd), "synthetic").is_err() => continue,
            _ => None,
        };
        only_two(tree.planned(), &["lib/one/a.txt", "lib/one/deep/b.txt"]);
    }
}

#[test]
fn only_a_system_folder_is_granted_whole() {
    let tree = Tree::new();
    let mut trust = tree.trust();
    // As when a program's own folder holds a system folder: the walk starts above it.
    trust.roots = vec![tree.lib("one")];
    let (folders, rest) = tree.plan(trust, &tree.1.join("lib"), LIMIT);
    assert_eq!(folders, ["lib/one"]);
    assert_eq!(rest, ["lib/two/c.txt", "lib/two/deep/d.txt"]);
}

#[test]
fn a_file_system_mounted_below_a_sealed_folder_seals_nothing() {
    let tree = Tree::new();
    let trust = tree.trust();
    let path = tree.lib("one");
    let metadata = fs::metadata(&path).unwrap();
    let parent = |device| Tally {
        device,
        inode: 1,
        sealed: true,
        covered: true,
        unproven: 1,
        grants: 0,
        folders: 0,
    };
    for (device, sealed) in [(metadata.dev(), true), (metadata.dev() + 1, false)] {
        let parent = parent(device);
        let tally = Tally::new(&trust, &path, &metadata, Some(&parent), 0, (0, 0));
        assert_eq!(tally.sealed, sealed);
    }
}

#[test]
fn a_file_beside_a_granted_folder_or_with_a_sealed_copy_keeps_its_record() {
    let map = |paths: &[&str]| -> BTreeMap<PathBuf, (u64, u64)> {
        paths.iter().map(|path| (path.into(), (1, 2))).collect()
    };
    let files = map(&[
        "/usr/lib/one",
        "/usr/lib/one-more/x",
        "/usr/lib/one.d/x",
        "/usr/lib/one/deep/x",
        "/usr/lib/one/library.so",
        "/usr/lib/one/x",
        "/usr/lib/three",
        "/usr/lib/two/x",
    ]);
    let kept = BTreeSet::from([PathBuf::from("/usr/lib/one/library.so")]);
    let mut folders = map(&["/usr/lib/one", "/usr/lib/two"]);
    let rest = remaining(files.clone(), &folders, &kept);
    assert_eq!(
        rest,
        map(&[
            "/usr/lib/one-more/x",
            "/usr/lib/one.d/x",
            "/usr/lib/one/library.so",
            "/usr/lib/three",
        ])
    );
    folders.clear();
    assert_eq!(remaining(files.clone(), &folders, &kept), files);
}

#[test]
fn a_launch_trusts_root_in_the_system_folders_alone() {
    let trust = Trust::default();
    assert_eq!((trust.owner, trust.top.to_str()), (0, Some("/")));
    assert!(trust.covers(Path::new("/usr/share/synthetic"), 0o755));
    assert!(!trust.covers(Path::new("/usr/share/synthetic"), 0o750));
    for path in ["/usr/libexec", "/etc", "/usr", "/opt/synthetic", "/home/a"] {
        assert!(!trust.covers(Path::new(path), 0o755), "{path}");
    }
}
