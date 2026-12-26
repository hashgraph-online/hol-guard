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

#[cfg(target_os = "linux")]
#[test]
fn a_copy_keeps_the_address_marks() {
    use rustix::fs::{getxattr, setxattr, XattrFlags};
    use rustix::io::Errno;
    let folder = folder("address");
    let (from, to) = (folder.join("held"), folder.join("copy"));
    fs::write(&from, b"setup").expect("held");
    fs::write(&to, b"setup").expect("copy");
    let marks: [(&str, &[u8]); 2] = [
        (
            "user.xdg.origin.url",
            b"https://downloads.example.test/setup",
        ),
        ("user.xdg.referrer.url", b"https://downloads.example.test/"),
    ];
    for (name, mark) in marks {
        match setxattr(&from, name, mark, XattrFlags::empty()) {
            Ok(()) => {}
            // A temporary folder on a volume with no user attributes has no mark to keep.
            Err(Errno::NOTSUP) => return,
            Err(error) => panic!("mark: {error}"),
        }
    }
    carry(&from, &to).expect("carried");
    for (name, mark) in marks {
        let mut value = [0_u8; 64];
        let length = getxattr(&to, name, &mut value[..]).expect("mark kept");
        assert_eq!(&value[..length], mark);
    }
    let _ = fs::remove_dir_all(&folder);
}

#[cfg(windows)]
#[test]
fn a_copy_keeps_the_zone_mark() {
    let folder = folder("zone");
    let (from, to) = (folder.join("held"), folder.join("copy"));
    fs::write(&from, b"setup").expect("held");
    fs::write(&to, b"setup").expect("copy");
    let stream = |path: &std::path::Path| format!("{}:Zone.Identifier", path.display());
    let mark = b"[ZoneTransfer]\r\nZoneId=3\r\n";
    fs::write(stream(&from), mark).expect("mark");
    carry(&from, &to).expect("carried");
    assert_eq!(fs::read(stream(&to)).expect("mark kept"), mark);
    assert_eq!(fs::read(&to).expect("contents"), b"setup");
    let _ = fs::remove_dir_all(&folder);
}
