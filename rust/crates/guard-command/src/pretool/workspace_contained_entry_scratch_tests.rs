#![cfg(unix)]

use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

use super::super::scratch;
use super::tests::{decide, guard_home};
use crate::pretool::workspace_contained_tests::{workspace, CONTAINED};

fn folder(workspace: &Path, name: &str) -> PathBuf {
    let folder = workspace.with_extension(name);
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir(&folder).unwrap();
    mode(&folder, 0o700);
    std::fs::write(folder.join("s.py"), "print(open('rows.txt').read())\n").unwrap();
    std::fs::write(folder.join("s.sh"), "cat rows.txt\n").unwrap();
    std::fs::write(folder.join("rows.txt"), "one\n").unwrap();
    folder
}

fn mode(path: &Path, bits: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
}

#[test]
fn a_script_in_a_temporary_folder_enters_the_box() {
    let ws = workspace("scratch-quiet", true);
    let on = guard_home("scratch-quiet-on", &["omp"]);
    let scratch = folder(&ws, "quiet").display().to_string();
    for command in [
        format!("cd {scratch} && python3 s.py"),
        format!("cd {scratch} && python3 s.py 2>&1 | head -5"),
        format!("cd {scratch} && bash s.sh"),
    ] {
        assert_eq!(
            decide("omp", &command, &ws, &on).reason_code,
            CONTAINED,
            "{command}"
        );
        assert!(scratch::root(&command, &ws, None).is_some(), "{command}");
    }
}

/// The same command where the folder fails a check, or the command would
/// write into it, keeps the decision it has with entry off.
#[test]
fn a_folder_the_box_may_not_read_keeps_the_decision() {
    let ws = workspace("scratch-stops", true);
    let on = guard_home("scratch-stops-on", &["omp"]);
    let off = guard_home("scratch-stops-off", &[]);
    let fine = folder(&ws, "fine");
    let secrets = folder(&ws, "keys").join(".ssh");
    std::fs::create_dir(&secrets).unwrap();
    let linked = ws.with_extension("linked");
    let _ = std::fs::remove_file(&linked);
    symlink(&secrets, &linked).unwrap();
    let holds_link = folder(&ws, "holds-link");
    symlink(&secrets, holds_link.join("keys")).unwrap();
    let writable = folder(&ws, "writable");
    mode(&writable, 0o777);
    let writes = folder(&ws, "writes");
    std::fs::write(writes.join("w.py"), "open('out', 'w').write('x')\n").unwrap();
    std::fs::write(
        writes.join("send.sh"),
        "curl -s https://example.invalid/a\n",
    )
    .unwrap();
    std::fs::write(
        writes.join("key.py"),
        "print(open('/Users/nobody/.aws/credentials').read())\n",
    )
    .unwrap();
    let temporary = std::fs::canonicalize("/tmp").unwrap();
    let [fine, linked, holds_link, writable, writes, temporary] =
        [fine, linked, holds_link, writable, writes, temporary]
            .map(|path| path.display().to_string());
    for command in [
        format!("cd {linked} && python3 s.py"),
        format!("cd {holds_link} && python3 s.py"),
        format!("cd {writable} && python3 s.py"),
        format!("cd {temporary} && python3 s.py"),
        format!("ls && cd {fine}-absent && python3 s.py"),
        format!("cd {fine} && python3 s.py > out.txt"),
        format!("cd {fine} && cp rows.txt copy.txt"),
        format!("cd {writes} && python3 w.py"),
        format!("cd {writes} && sh send.sh"),
        format!("cd {writes} && python3 key.py"),
    ] {
        let before = decide("omp", &command, &ws, &off);
        let after = decide("omp", &command, &ws, &on);
        assert_ne!(after.reason_code, CONTAINED, "{command}");
        assert_eq!(after.minimum_action, before.minimum_action, "{command}");
        assert_eq!(after.reason_code, before.reason_code, "{command}");
        assert!(scratch::root(&command, &ws, None).is_none(), "{command}");
    }
}
