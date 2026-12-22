use std::fs;

use super::*;

fn folder(name: &str) -> std::path::PathBuf {
    let folder = std::env::temp_dir().join(format!("relay-mark-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(&folder).expect("folder");
    folder
}

#[test]
fn a_file_with_no_mark_carries_none() {
    let folder = folder("none");
    let (from, to) = (folder.join("held"), folder.join("copy"));
    fs::write(&from, b"report").expect("held");
    fs::write(&to, b"report").expect("copy");
    carry(&from, &to).expect("nothing to carry");
    let _ = fs::remove_dir_all(&folder);
}

#[cfg(target_os = "macos")]
#[test]
fn a_copy_keeps_the_quarantine_mark() {
    use rustix::fs::{getxattr, setxattr, XattrFlags};
    let folder = folder("quarantine");
    let (from, to) = (folder.join("held"), folder.join("copy"));
    fs::write(&from, b"setup").expect("held");
    fs::write(&to, b"setup").expect("copy");
    let mark = b"0083;6763a0f0;Chrome;";
    setxattr(&from, "com.apple.quarantine", mark, XattrFlags::empty()).expect("mark");
    carry(&from, &to).expect("carried");
    let mut value = [0_u8; 64];
    let length = getxattr(&to, "com.apple.quarantine", &mut value[..]).expect("mark kept");
    assert_eq!(&value[..length], mark);
    let _ = fs::remove_dir_all(&folder);
}
