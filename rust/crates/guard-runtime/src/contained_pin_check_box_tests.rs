//! The check inside a real box, on the command line a launch builds.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};

use super::{built_runtime, identity, Answer, Listener};

/// A folder under `base` whose whole path is `length` bytes.
fn padded(base: &Path, length: usize) -> PathBuf {
    let mut path = base.to_path_buf();
    while path.as_os_str().len() < length {
        let room = length - path.as_os_str().len() - 1;
        path = path.join("p".repeat(room.clamp(1, 200)));
    }
    assert_eq!(path.as_os_str().len(), length);
    std::fs::create_dir_all(&path).expect("long folder");
    path
}

/// Run `script` in the box with `private` as its private folder and `pins`
/// granted. `None` where this host cannot start the box.
fn boxed(
    root: &Path,
    private: &Path,
    pins: &[(&Path, [u64; 4])],
    script: &str,
) -> Option<(Answer, i32, String)> {
    let bwrap = ["/usr/bin/bwrap", "/bin/bwrap"]
        .into_iter()
        .find(|path| Path::new(path).is_file())?;
    let (workspace, upper, work) = (root.join("ws"), root.join("upper"), root.join("work"));
    for folder in [&workspace, &upper, &work] {
        let _ = std::fs::remove_dir_all(folder);
        std::fs::create_dir_all(folder).expect("box folder");
    }
    // Guard's own overlay route makes this folder, and refuses one it finds.
    let _ = std::fs::remove_dir(root.join("merged"));
    let listener = Listener::open(private).expect("listener");
    let runtime = built_runtime();
    let request = json!({
        "backend_executable": bwrap,
        "workspace": workspace,
        "private_root": private,
        "upper": upper,
        "work": work,
        "exec_roots": [],
        "read_files": pins.iter().map(|(path, _)| path).collect::<Vec<_>>(),
        "command": ["/bin/sh", "-c", script],
        "pinned": pins
            .iter()
            .map(|(path, seen)| json!({"path": path, "identity": seen}))
            .collect::<Vec<_>>(),
        "pin_check": listener.request(&runtime).expect("request"),
    });
    let reply = guard_command::restricted_pytest::evaluate("workspace_bubblewrap_argv", &request);
    let argv: Vec<String> = match reply.get("value") {
        Some(Value::Array(words)) => words
            .iter()
            .map(|word| word.as_str().expect("word").to_owned())
            .collect(),
        _ => panic!("{reply}"),
    };
    let out = Command::new(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("box");
    let said = listener.answer();
    let code = out.status.code().unwrap_or(-1);
    let error = String::from_utf8_lossy(&out.stderr);
    if said == Answer::Silent && error.starts_with("bwrap:") {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    Some((said, code, text))
}

/// What a boxed command tries against the check's two names and the socket.
const MEDDLE: &str = r#"
cd /run/guard-pins || exit 3
for name in check sock; do
  rm -f $name 2>/dev/null && echo removed $name
  mv $name moved 2>/dev/null && echo moved $name
  ln -sf /bin/sh $name 2>/dev/null && echo replaced $name
  umount $name 2>/dev/null && echo unmounted $name
done
echo x 2>/dev/null > added && echo added
umount /run/guard-pins 2>/dev/null && echo unmounted folder
mv /run/guard-pins /run/away 2>/dev/null && echo moved folder
python3 - <<'PY'
import socket
try:
    socket.socket(socket.AF_UNIX).connect("/run/guard-pins/sock")
    print("connected")
except OSError:
    print("refused")
PY
"#;

#[test]
fn the_box_runs_the_check_whatever_the_private_folder_is_called() {
    let root = tempfile::Builder::new()
        .prefix("pin-box-")
        .tempdir_in("/tmp")
        .expect("temporary folder");
    let root = std::fs::canonicalize(root.path()).expect("root");
    let (read, other) = (root.join("r.txt"), root.join("o.txt"));
    std::fs::write(&read, "pinned").expect("read");
    std::fs::write(&other, "outside").expect("other");
    let spaced = root.join("with space");
    std::fs::create_dir(&spaced).expect("spaced");
    let target = root.join("target");
    std::fs::create_dir(&target).expect("target");
    let link = root.join("link");
    std::os::unix::fs::symlink(&target, &link).expect("link");
    let folders = [
        padded(&root, 70),
        padded(&root.join("a"), 108),
        padded(&root.join("b"), 230),
        spaced,
        link,
    ];
    let seen = identity(&read).expect("read");
    for private in &folders {
        let pins = [(read.as_path(), seen)];
        let Some(ran) = boxed(&root, private, &pins, "echo ran") else {
            assert!(std::env::var_os("GUARD_REQUIRE_BOX").is_none(), "no box");
            return;
        };
        assert_eq!(ran, (Answer::Matched, 0, "ran\n".to_owned()), "{private:?}");
        let stale = [(other.as_path(), seen)];
        let refused = boxed(&root, private, &stale, "echo ran").expect("box");
        assert_eq!(refused, (Answer::Changed, 1, String::new()), "{private:?}");
        let meddled = boxed(&root, private, &pins, MEDDLE).expect("box");
        assert_eq!(meddled.0, Answer::Matched, "{private:?}");
        assert_eq!(meddled.2, "refused\n", "{private:?}");
    }
}
