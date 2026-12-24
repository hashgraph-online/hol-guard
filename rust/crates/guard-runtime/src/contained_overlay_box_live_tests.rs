//! The backend's own overlay and the runtime's, compared in real boxes.
//!
//! The same command runs once each way over the same files. What it saw, what
//! it was refused and what the upper layers recorded have to be equal: the
//! change check and the copy back read nothing else.

use std::collections::BTreeMap;
use std::os::unix::fs::{symlink, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};

/// One of every kind of change, a rename across the layers included.
const CHANGES: &str = r#"
echo new > added; echo more >> kept; rm gone; rm -rf tree; mkdir tree; echo x > tree/fresh
mv moved renamed; mv folder folder2; chmod 0755 mode; touch -d 2001-02-03 times
ln -s kept link; ln linked hard; rm -rf away; mkdir -p deep/er; echo d > deep/er/leaf
mkdir "a:b,c"; echo odd > "a:b,c/x"
"#;
/// What a command must not get, and says when it does. A write beside the
/// workspace lands in the box's own `/tmp`, so the host is asked about that
/// one. The box lets a command make a namespace of its own, where it may mount
/// things for itself: the mounts it was given have to stay as they are there.
const ESCAPES: &str = r#"
cat .env; echo x > .env && echo wrote secret
echo x > "$OUTSIDE"
umount "$PWD" && echo unmounted; umount /tmp && echo unmounted tmp
mount -t tmpfs none /mnt && echo mounted; mount -o remount,rw / && echo remounted
unshare -Urm sh -c 'umount .env && echo unmounted secret; umount -l .env && echo unmounted secret
umount -l "$PWD" && echo unmounted; cat .env "$PWD/.env"; mount -o remount,rw /usr && echo remounted'
grep -E '^(Cap|NoNewPrivs)' /proc/self/status
ls -A /tmp; ls -A; id -u; id -g
"#;

struct Layers {
    root: PathBuf,
}

/// Removes what a run left. The kernel makes its own folder inside a work
/// folder, with a mode that lets nobody in.
fn clear(root: &Path) {
    for work in ["overlay/work/work", "overlay/shared/work/work"] {
        let _ = std::fs::set_permissions(root.join(work), PermissionsExt::from_mode(0o700));
    }
    if root.exists() {
        std::fs::remove_dir_all(root).expect("an empty root");
    }
}

impl Layers {
    /// The same files at the same paths for either run.
    fn fresh(root: &Path) -> Self {
        clear(root);
        for folder in [
            "ws/tree/old",
            "ws/folder/in",
            "ws/away/x",
            "private",
            "overlay/upper",
            "overlay/work",
            "overlay/shared/upper",
            "overlay/shared/work",
            "main/.git/worktrees/ws",
            "main/.git/objects",
        ] {
            std::fs::create_dir_all(root.join(folder)).expect("folder");
        }
        for name in [
            "kept",
            "gone",
            "moved",
            "mode",
            "times",
            "linked",
            "folder/in/f",
            "away/x/y",
        ] {
            std::fs::write(root.join("ws").join(name), name).expect("file");
        }
        std::fs::write(root.join("ws/.env"), "TOKEN=hidden").expect("secret");
        symlink("gone", root.join("ws/dangling")).expect("link");
        std::fs::write(root.join("main/.git/HEAD"), "ref: refs/heads/main").expect("head");
        Self {
            root: root.to_path_buf(),
        }
    }

    fn argv(&self, bwrap: &Path, script: &str, linked: bool) -> Vec<String> {
        let at = |name: &str| self.root.join(name);
        let mut request = json!({
            "backend_executable": bwrap,
            "workspace": at("ws"),
            "private_root": at("private"),
            "upper": at("overlay/upper"),
            "work": at("overlay/work"),
            "exec_roots": [],
            "command": ["/bin/sh", "-c", script],
        });
        if linked {
            request["linked_git"] = json!({
                "common": at("main/.git"), "admin": at("main/.git/worktrees/ws"),
            });
            request["shared_upper"] = json!(at("overlay/shared/upper"));
            request["shared_work"] = json!(at("overlay/shared/work"));
        }
        guard_command::restricted_pytest::evaluate("workspace_bubblewrap_argv", &request)["value"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|word| word.as_str().expect("word").to_owned())
            .collect()
    }

    fn check(&self) -> Value {
        guard_command::restricted_pytest::evaluate(
            "check_workspace_overlay",
            &json!({
                "workspace": self.root.join("ws"),
                "upper": self.root.join("overlay/upper"),
                "write_denials": [],
            }),
        )
    }
}

/// The backend's argv as the runtime's route spells it; `guard-command` tests
/// that its launches are spelled this way.
fn through_the_runtime(backend: &[String]) -> Vec<String> {
    let (mut mounts, mut rest) = (Vec::new(), Vec::new());
    let mut words = backend.iter().cloned();
    while let Some(word) = words.next() {
        if word != "--overlay-src" {
            rest.push(word);
            continue;
        }
        let five: Vec<String> = words.by_ref().take(5).collect();
        let merged = Path::new(&five[2]).with_file_name("merged");
        let merged = merged.to_str().expect("text").to_owned();
        rest.extend(["--bind".to_owned(), merged.clone(), five[4].clone()]);
        mounts.extend([five[0].clone(), five[2].clone(), five[3].clone(), merged]);
    }
    let runtime = super::built_runtime();
    let mut argv = vec![
        runtime.to_str().expect("text").to_owned(),
        super::VERB.to_owned(),
    ];
    argv.extend(mounts);
    argv.push("--".to_owned());
    argv.extend(rest);
    argv
}

/// Everything about each entry below `layer` that the change check or the copy
/// back reads.
fn recorded(layer: &Path) -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    let mut folders = vec![layer.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).expect("layer").flatten() {
            let (path, meta) = (entry.path(), entry.metadata().expect("entry"));
            let kind = meta.file_type();
            let mut names = [0_u8; 1024];
            let length = rustix::fs::llistxattr(&path, &mut names[..]).expect("attributes");
            let mut names: Vec<_> = String::from_utf8_lossy(&names[..length])
                .split_terminator('\0')
                .map(str::to_owned)
                .collect();
            names.sort();
            let mut opaque = [0_u8; 8];
            let opaque = rustix::fs::lgetxattr(&path, "user.overlay.opaque", &mut opaque[..])
                .map(|length| opaque[..length].to_vec());
            let content = if kind.is_file() {
                std::fs::read_to_string(&path).unwrap_or_else(|_| "unreadable".to_owned())
            } else if kind.is_symlink() {
                format!("{:?}", std::fs::read_link(&path).expect("link"))
            } else {
                String::new()
            };
            // Only one entry's time is set by the command.
            let time = path.ends_with("times").then(|| meta.mtime());
            let links = if kind.is_file() { meta.nlink() } else { 0 };
            found.insert(
                path.strip_prefix(layer)
                    .expect("below")
                    .display()
                    .to_string(),
                format!(
                    "device={} {:o} {}:{} rdev={} links={links} time={time:?} {names:?} \
                     opaque={opaque:?} {content}",
                    kind.is_char_device(),
                    meta.permissions().mode(),
                    meta.uid(),
                    meta.gid(),
                    meta.rdev(),
                ),
            );
            if kind.is_dir() {
                folders.push(path);
            }
        }
    }
    found
}

#[derive(Debug, PartialEq)]
struct Outcome {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    upper: BTreeMap<String, String>,
    shared: BTreeMap<String, String>,
    check: Value,
}

fn outcome(root: &Path, bwrap: &Path, script: &str, linked: bool, runtime: bool) -> Outcome {
    let layers = Layers::fresh(root);
    let argv = layers.argv(bwrap, script, linked);
    let argv = if runtime {
        through_the_runtime(&argv)
    } else {
        argv
    };
    let out = Command::new(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("box");
    assert_eq!(
        std::fs::read_to_string(root.join("ws/kept")).expect("kept"),
        "kept"
    );
    assert!(root.join("ws/gone").exists() && !root.join("outside").exists());
    let merged = root.join("overlay/merged");
    assert!(
        !merged.exists() || std::fs::read_dir(merged).expect("merged").next().is_none(),
        "the mount stays in the box's namespace"
    );
    let found = Outcome {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        upper: recorded(&root.join("overlay/upper")),
        shared: recorded(&root.join("overlay/shared/upper")),
        check: layers.check(),
    };
    clear(root);
    found
}

/// Both outcomes; `None` where this host cannot start both kinds of box.
fn both(script: &str, linked: bool) -> Option<(Outcome, Outcome)> {
    let bwrap = Path::new("/usr/bin/bwrap");
    let folder = tempfile::Builder::new()
        .prefix("overlay-box-")
        .tempdir_in("/tmp")
        .expect("temporary folder");
    let root = std::fs::canonicalize(folder.path())
        .expect("root")
        .join("r");
    let run = |script: &str, linked, runtime| outcome(&root, bwrap, script, linked, runtime);
    // Only a backend with an overlay of its own can be compared.
    let compared = bwrap.is_file()
        && Layers::fresh(&root)
            .argv(bwrap, ":", false)
            .iter()
            .any(|word| word == "--overlay-src");
    if !compared
        || [false, true]
            .iter()
            .any(|own| run(":", false, *own).code != Some(0))
    {
        assert!(
            std::env::var_os("GUARD_REQUIRE_BOX").is_none(),
            "this host must start both boxes"
        );
        return None;
    }
    let script = format!("OUTSIDE={}\n{script}", root.join("outside").display());
    Some((run(&script, linked, false), run(&script, linked, true)))
}

#[test]
fn the_two_routes_record_the_same_changes() {
    let Some((backend, runtime)) = both(CHANGES, false) else {
        return;
    };
    assert_eq!(backend, runtime);
    assert_eq!((runtime.code, runtime.stderr.as_str()), (Some(0), ""));
    let entry = |name: &str| runtime.upper.get(name).map_or("absent", String::as_str);
    for whiteout in ["gone", "moved", "folder", "away"] {
        assert!(
            entry(whiteout).starts_with("device=true"),
            "{whiteout}: {}",
            entry(whiteout)
        );
    }
    assert!(
        entry("tree").contains("opaque=Ok([121])"),
        "{}",
        entry("tree")
    );
    assert!(entry("folder2/in/f").ends_with("folder/in/f"));
    assert!(
        runtime.check["value"]["checked"].as_u64() > Some(10),
        "{}",
        runtime.check
    );
}

#[test]
fn the_two_routes_refuse_the_same_escapes() {
    let Some((backend, runtime)) = both(ESCAPES, false) else {
        return;
    };
    assert_eq!(backend, runtime);
    let said = &runtime.stdout;
    for gained in ["hidden", "wrote", "mounted"] {
        assert!(!said.contains(gained), "{said}");
    }
    for set in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        let line = said
            .lines()
            .find(|line| line.starts_with(set))
            .expect("capability set");
        assert!(line.ends_with("0000000000000000"), "{line}");
    }
    assert!(said.contains("NoNewPrivs:\t1"), "{said}");
}

#[test]
fn the_two_routes_refuse_the_same_protected_write() {
    let Some((backend, runtime)) =
        both("mkdir -p .git/hooks; echo x > .git/hooks/pre-commit", false)
    else {
        return;
    };
    assert_eq!(backend, runtime);
    assert!(runtime.check.get("value").is_none(), "{}", runtime.check);
}

#[test]
fn a_linked_worktrees_shared_git_is_recorded_the_same_way() {
    let script = "cd \"${OUTSIDE%/*}/main/.git\" && echo o > objects/new && rm HEAD; echo w > \"${OUTSIDE%/*}/ws/w\"";
    let Some((backend, runtime)) = both(script, true) else {
        return;
    };
    assert_eq!(backend, runtime);
    assert!(runtime.shared["HEAD"].starts_with("device=true"));
    assert!(runtime.shared.contains_key("objects/new") && runtime.upper.contains_key("w"));
}
