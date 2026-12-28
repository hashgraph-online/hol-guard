//! How Windows, and Git on Windows, read a session's variables.
//!
//! Windows ignores the letter case of a variable's name, and most programs
//! are started with `Path`. Few of them have `HOME`; Git then works out the
//! home folder itself.
use std::path::Path;

/// `name` as the stamp keeps it. Python's hook also reads upper-case names.
pub(super) fn kept_name(name: String, windows: bool) -> String {
    if windows {
        name.to_uppercase()
    } else {
        name
    }
}

/// The home folder Git uses: `HOME`; on Windows without one, the home drive
/// and path when they name a folder, else the user's profile.
pub(super) fn git_home<'a>(
    variable: impl Fn(&str) -> Option<&'a str>,
    windows: bool,
) -> Option<String> {
    if let Some(home) = variable("HOME") {
        return Some(home.to_owned());
    }
    if !windows {
        return None;
    }
    variable("HOMEDRIVE")
        .zip(variable("HOMEPATH"))
        .map(|(drive, path)| format!("{drive}{path}"))
        .filter(|home| Path::new(home).is_dir())
        .or_else(|| variable("USERPROFILE").map(str::to_owned))
}

#[cfg(test)]
mod tests {
    use super::super::{collect_hook_execution_environment, dumps, environment_from};
    use super::{git_home, kept_name};
    use std::ffi::OsString;

    fn home(variables: &[(&str, &str)], windows: bool) -> Option<String> {
        git_home(
            |name| {
                variables
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| *value)
            },
            windows,
        )
    }

    #[test]
    fn only_windows_ignores_the_letter_case_of_a_name() {
        assert_eq!(kept_name("Path".into(), true), "PATH");
        assert_eq!(kept_name("Git_Dir".into(), true), "GIT_DIR");
        assert_eq!(kept_name("Path".into(), false), "Path");
    }

    #[test]
    fn home_is_what_git_would_use() {
        let folder = tempfile::tempdir().unwrap();
        let there = folder.path().to_str().unwrap();
        let profile = ("USERPROFILE", "profile");
        let set = ("HOME", "home");
        assert_eq!(home(&[set, profile], true).unwrap(), "home");
        assert_eq!(home(&[profile], true).unwrap(), "profile");
        // A home drive that is not the profile is where Git looks first, so
        // the stamp must not name the profile.
        let drive = [("HOMEDRIVE", ""), ("HOMEPATH", there), profile];
        assert_eq!(home(&drive, true).unwrap(), there);
        let gone = format!("{there}/gone");
        let missing = [("HOMEDRIVE", ""), ("HOMEPATH", gone.as_str()), profile];
        assert_eq!(home(&missing, true).unwrap(), "profile");
        assert_eq!(home(&[], true), None);
        assert_eq!(home(&drive, false), None);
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
    }
}
