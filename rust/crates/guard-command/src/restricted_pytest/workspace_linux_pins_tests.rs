use std::os::unix::fs::{symlink, MetadataExt};
use std::path::Path;

use super::{guarded, Pin};

fn pin(path: &Path) -> Pin {
    let seen = std::fs::symlink_metadata(path).expect("metadata");
    let names = if seen.is_file() { seen.nlink() } else { 0 };
    Pin {
        path: path.to_path_buf(),
        identity: [seen.dev(), seen.ino(), 0, names],
    }
}

fn run(pins: &[Pin], path: &Path) -> (bool, String) {
    let argv = guarded(pins, vec!["/bin/cat".into(), path.display().to_string()]);
    let out = std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("run");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    (out.status.success(), text)
}

#[test]
fn the_command_runs_only_while_each_granted_path_is_the_pinned_one() {
    let root = tempfile::tempdir().expect("temporary folder");
    let (read, other) = (root.path().join("r.txt"), root.path().join("o.txt"));
    let folder = root.path().join("folder");
    std::fs::write(&read, "pinned").expect("read");
    std::fs::write(&other, "outside").expect("other");
    std::fs::create_dir(&folder).expect("folder");
    let pins = [pin(&read), pin(&folder)];
    assert_eq!(run(&pins, &read), (true, "pinned".to_owned()));
    std::fs::write(&read, "grown").expect("same file");
    assert_eq!(run(&pins, &read), (true, "grown".to_owned()));
    std::fs::remove_file(&read).expect("remove");
    symlink(&other, &read).expect("swap");
    assert_eq!(run(&pins, &read), (false, String::new()));
    std::fs::remove_file(&read).expect("remove");
    std::fs::hard_link(&other, &read).expect("second name");
    assert_eq!(run(&pins, &read), (false, String::new()));
}
