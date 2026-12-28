//! How Windows, and Git on Windows, read a session's variables.
//!
//! Windows ignores the letter case of a variable's name, and most programs
//! are started with `Path`. Few of them have `HOME`; each program then works
//! out the home folder itself.

use std::ffi::OsStr;

/// `name` as the stamp keeps it. Python's hook also reads upper-case names.
pub(super) fn kept_name(name: String, windows: bool) -> String {
    if windows {
        name.to_uppercase()
    } else {
        name
    }
}

/// Whether `name` is the variable `wanted`, spelled the way the system allows.
pub(super) fn same_name(name: &OsStr, wanted: &str, windows: bool) -> bool {
    name == wanted || (windows && name.eq_ignore_ascii_case(wanted))
}

/// The home folder every program of this session uses: `HOME`; on Windows
/// without one, the user's profile, and only when the home drive and path
/// name it too.
///
/// Git prefers the drive and path, Python and Cargo the profile. Where the
/// two differ no single answer is right, so there is none and the review
/// stays. The names alone decide: a drive on a network could hold up the hook.
pub(super) fn shared_home<'a>(
    variable: impl Fn(&str) -> Option<&'a str>,
    windows: bool,
) -> Option<&'a str> {
    if let Some(home) = variable("HOME") {
        return Some(home);
    }
    if !windows {
        return None;
    }
    let profile = variable("USERPROFILE").filter(|profile| !profile.is_empty())?;
    let [drive, path] = ["HOMEDRIVE", "HOMEPATH"].map(|name| variable(name).unwrap_or_default());
    let agreed = format!("{drive}{path}");
    (agreed.is_empty() || folded(&agreed) == folded(profile)).then_some(profile)
}

/// `folder` in the one spelling its equals share: separators, letter case and
/// closing separators do not matter to Windows. `C:/` stays apart from `C:`,
/// which is the folder a program is in on that drive.
fn folded(folder: &str) -> String {
    let folder = folder.replace('\\', "/").to_ascii_lowercase();
    match folder.trim_end_matches('/') {
        cut if cut.is_empty() || cut.ends_with(':') => folder,
        cut => cut.to_owned(),
    }
}

/// `home`, when it is the folder whose Cargo and Go settings Guard reads. On
/// Windows that is the profile, else the home drive and path, never `HOME`.
/// Settings at the default place below another `HOME` have not been read, and
/// without a profile or home drive no folder is known to be the one read.
pub(super) fn scanned_home<'a>(
    home: Option<&'a str>,
    variable: impl Fn(&str) -> Option<&'a str>,
    windows: bool,
) -> Option<&'a str> {
    let [profile, drive, path] =
        ["USERPROFILE", "HOMEDRIVE", "HOMEPATH"].map(|name| variable(name).unwrap_or_default());
    let read = if profile.is_empty() {
        format!("{drive}{path}")
    } else {
        profile.to_owned()
    };
    home.filter(|home| !windows || (!read.is_empty() && folded(&read) == folded(home)))
}

#[cfg(test)]
mod tests {
    use super::super::{collect_hook_execution_environment, dumps, environment_from};
    use super::{kept_name, same_name, scanned_home, shared_home};
    use std::ffi::{OsStr, OsString};

    fn home(variables: &[(&str, &str)], windows: bool) -> Option<String> {
        shared_home(
            |name| {
                variables
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| *value)
            },
            windows,
        )
        .map(str::to_owned)
    }

    #[test]
    fn only_windows_ignores_the_letter_case_of_a_name() {
        assert_eq!(kept_name("Path".into(), true), "PATH");
        assert_eq!(kept_name("Git_Dir".into(), true), "GIT_DIR");
        assert_eq!(kept_name("Path".into(), false), "Path");
        let given = OsStr::new("cursor_Transcript_path");
        assert!(same_name(given, "CURSOR_TRANSCRIPT_PATH", true));
        assert!(!same_name(given, "CURSOR_TRANSCRIPT_PATH", false));
    }

    #[test]
    fn harness_bookkeeping_is_left_out_in_any_spelling_windows_accepts() {
        let names = |bookkeeping: &str| {
            let session = [("PATH", "tools"), (bookkeeping, "transcript")];
            let environment = environment_from(
                session.map(|(name, value)| (OsString::from(name), OsString::from(value))),
            );
            let mut text = String::new();
            dumps(
                &collect_hook_execution_environment(&environment),
                true,
                false,
                &mut text,
            );
            let stamp: serde_json::Value = serde_json::from_str(&text).unwrap();
            stamp["environment_names"].clone()
        };
        assert_eq!(names("CURSOR_TRANSCRIPT_PATH"), serde_json::json!(["PATH"]));
        let spelled = names("cursor_transcript_path");
        let kept = spelled.as_array().unwrap().len();
        assert_eq!(kept, if cfg!(windows) { 1 } else { 2 });
    }

    #[test]
    fn home_is_the_one_folder_every_program_would_use() {
        let profile = ("USERPROFILE", r"C:\Users\sample");
        let there = profile.1;
        assert_eq!(home(&[("HOME", "home"), profile], true).unwrap(), "home");
        assert_eq!(home(&[profile], true).unwrap(), there);
        let same = [("HOMEDRIVE", "c:"), ("HOMEPATH", r"\users\sample"), profile];
        assert_eq!(home(&same, true).unwrap(), there);
        let spelled = [same[0], same[1], ("USERPROFILE", "C:/Users/sample/")];
        assert_eq!(home(&spelled, true).unwrap(), "C:/Users/sample/");
        // The drive's root is not the folder a program is in on that drive.
        let root = [("HOMEDRIVE", "D:"), ("USERPROFILE", r"D:\")];
        assert_eq!(home(&root, true), None);
        // Git would look on the home drive, Python in the profile.
        for (drive, path) in [("H:", r"\"), ("C:", r"\Windows\system32"), ("C:", "")] {
            let apart = [("HOMEDRIVE", drive), ("HOMEPATH", path), profile];
            assert_eq!(home(&apart, true), None, "{drive}{path}");
        }
        assert_eq!(home(&same[..2], true), None);
        assert_eq!(home(&[("USERPROFILE", "")], true), None);
        assert_eq!(home(&same, false), None);
    }

    #[test]
    fn a_home_guard_does_not_read_has_no_default_settings() {
        let marks = |variables: &[(&str, &str)]| {
            let sent: serde_json::Map<_, _> = variables
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).into()))
                .collect();
            let read = crate::hook_payload_facts_op::cli_environment_projection(sent.into());
            let read = read.unwrap();
            ["cargo_home_default", "appdata_default"].map(|mark| read[mark] == true)
        };
        let own = [
            ("CARGO_HOME", r"C:\Users\sample\.cargo"),
            ("APPDATA", r"C:\Users\sample\AppData\Roaming"),
        ];
        let windows = [cfg!(windows); 2];
        let profile = ("USERPROFILE", r"C:\Users\sample");
        assert_eq!(marks(&[own[0], own[1], profile]), windows);
        let spelled = ("HOME", "c:/users/sample/");
        assert_eq!(marks(&[own[0], own[1], profile, spelled]), windows);
        // The settings below `HOME` are not the ones Guard reads.
        let home = ("HOME", r"C:\Users\sample");
        let elsewhere = ("USERPROFILE", r"D:\profile");
        assert_eq!(marks(&[own[0], own[1], home, elsewhere]), [false; 2]);
        let drive = [("HOMEDRIVE", "D:"), ("HOMEPATH", r"\profile")];
        assert_eq!(
            marks(&[own[0], own[1], home, drive[0], drive[1]]),
            [false; 2]
        );
        // Nothing says which folder Guard reads.
        assert_eq!(marks(&[own[0], own[1], home]), [false; 2]);
        assert_eq!(scanned_home(Some("/"), |_| None, true), None);
        assert_eq!(scanned_home(Some("/a"), |_| Some("/b"), false), Some("/a"));
    }

    #[test]
    fn a_session_with_path_and_no_home_is_stamped_as_windows_reads_it() {
        let session = [("Path", "tools"), ("USERPROFILE", "profile")];
        let environment = environment_from(
            session.map(|(name, value)| (OsString::from(name), OsString::from(value))),
        );
        let mut text = String::new();
        dumps(
            &collect_hook_execution_environment(&environment),
            true,
            false,
            &mut text,
        );
        let stamp: serde_json::Value = serde_json::from_str(&text).unwrap();
        let (path, home) = if cfg!(windows) {
            ("tools".into(), "profile".into())
        } else {
            ("".into(), serde_json::Value::Null)
        };
        assert_eq!((&stamp["path"], &stamp["home"]), (&path, &home));
        // The slower command-line route sends only the variables it needs.
        let sent = serde_json::json!({"PATH": "tools", "USERPROFILE": "profile"});
        let read = crate::hook_payload_facts_op::cli_environment_projection(sent).unwrap();
        assert_eq!(read["home"], home);
    }
}
