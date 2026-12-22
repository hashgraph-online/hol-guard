//! A box that hides installed packages never writes back over them.

use super::*;
use base64::Engine;
use sha2::{Digest, Sha256};
use std::process::Command;

const SITE: &str = ".venv/lib/python3.12/site-packages";

/// Links `count` files into the site-packages of `ws` from a store beside it,
/// with no `RECORD` to vouch for them.
fn linked_packages(root: &Path, count: usize) -> Vec<PathBuf> {
    let ws = root.join("ws");
    let store = root.join("store");
    std::fs::create_dir_all(ws.join(SITE)).unwrap();
    std::fs::create_dir_all(&store).unwrap();
    std::fs::write(ws.join(".venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    (0..count)
        .map(|number| {
            let kept = store.join(format!("part{number}.py"));
            std::fs::write(&kept, "VALUE = 1\n").unwrap();
            let linked = ws.join(SITE).join(format!("part{number}.py"));
            std::fs::hard_link(kept, &linked).unwrap();
            linked
        })
        .collect()
}

/// One hidden file is masked on its own; past the limit for that, the whole
/// folder is hidden. Neither lets a command change the user's packages.
#[test]
fn writes_and_removals_leave_hidden_packages_as_they_were() {
    if !available() {
        return;
    }
    for (name, count) in [("hidden-file", 1), ("hidden-folder", 300)] {
        let root = root(name);
        let linked = linked_packages(&root, count);
        let ws = root.join("ws");
        for script in [
            format!(
                "echo changed > {SITE}/part0.py; echo new > {SITE}/added.py; cat {SITE}/part0.py"
            ),
            "rm -rf .venv".to_owned(),
        ] {
            let (_, bwrap) = select_backend("linux", None, "/usr/bin:/bin").unwrap();
            let mut request = input(&root, &["/bin/sh", "-c", &script]);
            request.backend_executable = bwrap;
            let argv = workspace_argv(&request).unwrap();
            let output = Command::new(&argv[0]).args(&argv[1..]).output().unwrap();
            assert!(!String::from_utf8_lossy(&output.stdout).contains("VALUE"));
            super::super::super::workspace_overlay::apply(&request.upper, &ws, &[]).unwrap();
            for file in &linked {
                assert_eq!(
                    std::fs::read_to_string(file).unwrap(),
                    "VALUE = 1\n",
                    "{script}"
                );
            }
        }
        super::super::remove_overlay_root(&root.join("overlay"));
    }
}

#[test]
fn a_package_its_record_lists_is_read_and_one_with_no_row_is_not() {
    if !available() {
        return;
    }
    let root = root("record");
    linked_packages(&root, 2);
    let ws = root.join("ws");
    let digest =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest("VALUE = 1\n"));
    let record = ws.join(SITE).join("sample-1.0.dist-info");
    std::fs::create_dir_all(&record).unwrap();
    std::fs::write(
        record.join("RECORD"),
        format!("part0.py,sha256={digest},10\n"),
    )
    .unwrap();
    let (_, bwrap) = select_backend("linux", None, "/usr/bin:/bin").unwrap();
    for (file, read) in [("part0.py", true), ("part1.py", false)] {
        let script = format!("cat {SITE}/{file}");
        let mut request = input(&root, &["/bin/sh", "-c", &script]);
        request.backend_executable = bwrap.clone();
        let argv = workspace_argv(&request).unwrap();
        let output = Command::new(&argv[0]).args(&argv[1..]).output().unwrap();
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).contains("VALUE"),
            read,
            "{file}"
        );
    }
    super::super::remove_overlay_root(&root.join("overlay"));
}
