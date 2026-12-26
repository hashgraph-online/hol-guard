//! Drive paths as Git Bash spells them.
//!
//! Agents on Windows run their commands in Git Bash, where `/c/work/app` is
//! the folder Windows calls `C:\work\app`. Windows itself reads that spelling
//! as `\c\work\app` on the current drive. Only the shell's own `cd` is read in
//! the drive spelling here: the steps after it then start from the folder it
//! entered. A path given to a program, Git's `-C` included, stays as written.

use std::borrow::Cow;
use std::path::Path;

/// `value` in its drive spelling when Git Bash would read it as a drive path,
/// otherwise `value` as written.
///
/// Another shell takes `/c/work` as a folder named `c` at the root of the
/// drive `cwd` is on. When that folder exists the spelling could mean either
/// one, so it stays as written and keeps its review.
pub(crate) fn drive_reading<'a>(value: &'a str, cwd: Option<&Path>) -> Cow<'a, str> {
    if !cfg!(windows) {
        return Cow::Borrowed(value);
    }
    let Some(spelled) = drive_spelling(value) else {
        return Cow::Borrowed(value);
    };
    let Some(root) = cwd.and_then(|cwd| cwd.ancestors().last()) else {
        return Cow::Borrowed(value);
    };
    // Only an answer that says the folder is absent settles it.
    let other = root.join(&value[1..2]);
    match std::fs::symlink_metadata(other) {
        Err(error) if root.is_absolute() && error.kind() == std::io::ErrorKind::NotFound => {
            Cow::Owned(spelled)
        }
        _ => Cow::Borrowed(value),
    }
}

/// `/c/work/app` as `C:/work/app`: one lower-case letter between two
/// slashes, as Git Bash prints it, and no character that would give the rest
/// another meaning on Windows.
fn drive_spelling(value: &str) -> Option<String> {
    let rest = value.strip_prefix('/')?;
    let letter = rest.chars().next().filter(char::is_ascii_lowercase)?;
    let below = &rest[1..];
    if !(below.is_empty() || below.starts_with('/'))
        || below.starts_with("//")
        || below.contains(['\\', ':'])
    {
        return None;
    }
    let below = if below.is_empty() { "/" } else { below };
    Some(format!("{}:{below}", letter.to_ascii_uppercase()))
}

#[cfg(test)]
mod tests {
    use super::{drive_reading, drive_spelling};
    use std::path::Path;

    #[test]
    fn only_a_single_letter_folder_at_the_root_is_a_drive() {
        for (value, spelled) in [
            ("/c/work/app", "C:/work/app"),
            ("/d/", "D:/"),
            ("/c", "C:/"),
            ("/c/work/../app", "C:/work/../app"),
        ] {
            assert_eq!(drive_spelling(value).as_deref(), Some(spelled), "{value}");
        }
        for value in [
            "",
            "/",
            "c/work",
            "//c/work",
            "/c//work",
            "/C/work",
            "/cd/work",
            "/1/work",
            "/c:/work",
            "/c/work\\app",
            "/c/work:stream",
            "/tmp/work",
            "C:/work",
            "~/c/work",
            "/é/work",
        ] {
            assert_eq!(drive_spelling(value), None, "{value}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn other_hosts_keep_the_spelling() {
        assert_eq!(
            drive_reading("/c/work", Some(Path::new("/home"))),
            "/c/work"
        );
    }

    /// Only the shell reads `/c/work` as a drive. A program handed it as an
    /// option takes it as it stands, and so does a `cd` where the letter names
    /// a real folder.
    #[cfg(windows)]
    #[test]
    fn a_program_option_keeps_the_spelling_and_proves_nothing() {
        use crate::pretool::{directory_targets, PathContext};
        let temp = tempfile::Builder::new().prefix("drive").tempdir().unwrap();
        let home = std::fs::canonicalize(temp.path()).unwrap();
        let home = home
            .to_str()
            .unwrap()
            .trim_start_matches(r"\\?\")
            .to_owned();
        std::fs::create_dir_all(format!(r"{home}\app\web")).unwrap();
        let app = format!(r"{home}\app");
        let context = PathContext::for_session(Some(&home), Some(&app), None);
        let (drive, below) = app.split_once(':').unwrap();
        let below = below.replace('\\', "/");
        let spelled = format!("/{}{below}/web", drive.to_ascii_lowercase());
        let entry = format!(r"{drive}:\{}", drive.to_ascii_lowercase());
        let unambiguous = std::fs::symlink_metadata(entry)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
        assert_eq!(
            directory_targets::verified_cwd_target(&spelled, context).is_some(),
            unambiguous
        );
        assert_eq!(
            directory_targets::verified_option_target(&spelled, context),
            None
        );
        assert_eq!(
            directory_targets::verified_option_target(&format!("{below}/web"), context),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_drive_reading_needs_a_folder_on_a_drive_to_compare_with() {
        assert_eq!(drive_reading("/c/work", None), "/c/work");
        assert_eq!(drive_reading("/c/work", Some(Path::new("app"))), "/c/work");
        assert_eq!(drive_reading("/tmp/x", Some(Path::new("C:\\"))), "/tmp/x");
    }
}
