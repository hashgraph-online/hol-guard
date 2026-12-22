use super::{entry_is_replaceable, is_scratch_target, scratch_name, scratch_target};
use std::path::Path;

#[test]
fn a_plain_log_name_directly_below_tmp_is_a_scratch_name() {
    for (word, name) in [
        ("/tmp/hg-typecheck-scratch.log", "hg-typecheck-scratch.log"),
        ("/tmp/report_1.txt", "report_1.txt"),
        ("/tmp/out.v2.out", "out.v2.out"),
        ("/tmp/UPPER.LOG.log", "UPPER.LOG.log"),
    ] {
        assert_eq!(scratch_name(word), Some(name), "{word}");
    }
}

#[test]
fn every_other_word_is_not_a_scratch_name() {
    let long = format!("/tmp/{}.log", "a".repeat(130));
    for word in [
        "/tmp/sub/x.log",
        "/tmp//x.log",
        "/tmp/../x.log",
        "/tmp/./x.log",
        "/tmp/.x.log",
        "/tmp/x.sh",
        "/tmp/x",
        "/tmp/.log",
        "/tmp/log",
        "/tmp/",
        "/tmp",
        "/tmp/x.log.sh",
        "/tmp/x y.log",
        "/tmp/x:stream.log",
        "/tmp/x\\y.log",
        "/tmp/x$.log",
        "/tmp/x~1.log",
        "/tmp/CON.log",
        "/tmp/nul.txt",
        "/tmp/com1.out",
        "/tmp/lpt9.log",
        "/var/tmp/x.log",
        "/etc/x.log",
        "tmp/x.log",
        "x.log",
        "~/x.log",
        long.as_str(),
    ] {
        assert_eq!(scratch_name(word), None, "{word}");
    }
}

#[test]
fn without_a_profile_temporary_folder_no_word_is_planned() {
    // The `/tmp` word is read as the profile folder only on Windows, and only
    // while TEMP and TMP name it; no home here has such a folder.
    let home = tempfile::tempdir().unwrap();
    let home = home.path().to_str();
    for home in [None, home, Some("relative")] {
        assert_eq!(scratch_target("/tmp/x.log", home), None);
        assert!(!is_scratch_target(Path::new("/tmp/x.log"), home));
    }
}

#[test]
fn an_entry_is_replaceable_only_when_absent_or_a_regular_file() {
    let folder = tempfile::tempdir().unwrap();
    let folder = folder.path();
    assert!(entry_is_replaceable(&folder.join("absent.log")));
    std::fs::write(folder.join("plain.log"), "x").unwrap();
    assert!(entry_is_replaceable(&folder.join("plain.log")));
    std::fs::create_dir(folder.join("dir.log")).unwrap();
    assert!(!entry_is_replaceable(&folder.join("dir.log")));
}

#[cfg(windows)]
#[test]
fn a_link_is_never_replaceable() {
    let folder = tempfile::tempdir().unwrap();
    let folder = folder.path();
    std::fs::write(folder.join("real.log"), "x").unwrap();
    std::fs::create_dir(folder.join("real-dir")).unwrap();
    std::os::windows::fs::symlink_file(folder.join("real.log"), folder.join("file-link.log"))
        .unwrap();
    std::os::windows::fs::symlink_dir(folder.join("real-dir"), folder.join("dir-link.log"))
        .unwrap();
    let junction = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(folder.join("junction.log"))
        .arg(folder.join("real-dir"))
        .output()
        .unwrap();
    assert!(junction.status.success(), "{junction:?}");
    for name in ["file-link.log", "dir-link.log", "junction.log"] {
        assert!(!entry_is_replaceable(&folder.join(name)), "{name}");
    }
}
