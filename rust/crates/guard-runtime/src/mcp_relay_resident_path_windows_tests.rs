use super::{launcher_path, ProcessFacts};
use std::ffi::OsString;
use std::path::PathBuf;

fn process(cwd: Option<&str>, path: Option<&str>) -> ProcessFacts {
    ProcessFacts {
        path: path.map(OsString::from),
        cwd: cwd.map(PathBuf::from),
        home: None,
    }
}

#[test]
fn windows_path_anchors_relative_entries_like_the_python_relay() {
    for (cwd, input, expected) in [
        (
            r"C:\repo",
            r"C:\Windows;D:\Tools;;node_modules/.bin;..\scripts",
            r"C:\Windows;D:\Tools;;C:\repo\node_modules/.bin;C:\repo\..\scripts",
        ),
        (
            r"C:\repo\",
            r"node_modules\.bin;;D:\Tools",
            r"C:\repo\node_modules\.bin;;D:\Tools",
        ),
        (
            r"\\server\share",
            r"relative;\\other\share\tools",
            r"\\server\share\relative;\\other\share\tools",
        ),
    ] {
        assert_eq!(
            launcher_path(&process(Some(cwd), Some(input))),
            Some(Some(expected.to_owned())),
            "{cwd} {input}"
        );
    }
    let absolute = r"C:\Windows;D:\Tools;;\\other\share\tools";
    assert_eq!(
        launcher_path(&process(None, Some(absolute))),
        Some(Some(absolute.to_owned()))
    );
    assert_eq!(launcher_path(&process(None, None)), Some(None));
    assert_eq!(
        launcher_path(&process(None, Some(""))),
        Some(Some(String::new()))
    );
}

#[test]
fn windows_ambiguous_launcher_entries_defer() {
    for path in [
        r"\rooted",
        "/rooted",
        "C:drive-relative",
        "D:other-drive",
        "x\0y",
    ] {
        assert_eq!(
            launcher_path(&process(Some(r"C:\repo"), Some(path))),
            None,
            "{path:?}"
        );
    }
    assert_eq!(launcher_path(&process(None, Some("node_modules"))), None);
    assert_eq!(
        launcher_path(&process(Some("relative"), Some("node_modules"))),
        None
    );
}
