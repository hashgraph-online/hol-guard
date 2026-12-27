//! Path presence observation at the stored-skill export boundary.
//!
//! The caller has already authorized an existing stored row. This helper
//! accepts its path, the effective interpreter home and the reporting CLI's
//! working directory. It does not open the file or infer local trust.

use std::{
    fs, io,
    path::{Component, Path, PathBuf},
};

use guard_command::aibom_reporting::{StoredExportError, StoredSkillObservation};

/// The calling interpreter changed from selective stat errors to
/// os.path.exists (which treats every stat error as "not present") in 3.14.
#[derive(Clone, Copy)]
pub(crate) enum ExistsErrors {
    Selective,
    NotPresent,
}

fn missing(error: &io::Error, errors: ExistsErrors) -> bool {
    if matches!(errors, ExistsErrors::NotPresent) {
        return true;
    }
    let code = error.raw_os_error();
    #[cfg(unix)]
    if code.is_some_and(|n| matches!(n, libc::ENOENT | libc::ENOTDIR | libc::EBADF | libc::ELOOP)) {
        return true;
    }
    #[cfg(windows)]
    if code.is_some_and(|n| matches!(n, 2 | 3 | 6 | 21 | 123 | 1921 | 267)) {
        return true;
    }
    error.kind() == io::ErrorKind::NotFound
}

pub(crate) fn observes(
    raw: Option<&serde_json::Value>,
    cwd: &Path,
    user_home: Option<&Path>,
    errors: ExistsErrors,
) -> Result<StoredSkillObservation, StoredExportError> {
    let Some(raw) = raw.and_then(serde_json::Value::as_str).filter(|raw| {
        !raw.trim_matches(|character: char| {
            character.is_whitespace() || ('\u{001c}'..='\u{001f}').contains(&character)
        })
        .is_empty()
    }) else {
        return Ok(StoredSkillObservation::NotApplicable);
    };
    let spelling = expand(raw, user_home)?;
    let observed = if spelling.is_absolute() {
        spelling.clone()
    } else if cwd.is_absolute()
        && !spelling.has_root()
        && !matches!(spelling.components().next(), Some(Component::Prefix(_)))
    {
        cwd.join(&spelling)
    } else {
        // Never consult the resident's incidental current drive or directory.
        return Err(StoredExportError::SkillPathUnavailable);
    };
    if raw.contains('\0') {
        return Ok(StoredSkillObservation::Absent);
    }
    match fs::metadata(observed) {
        Ok(_) => Ok(StoredSkillObservation::Present(spelling)),
        Err(error) if missing(&error, errors) => Ok(StoredSkillObservation::Absent),
        Err(_) => Err(StoredExportError::SkillPathUnavailable),
    }
}

fn expand(raw: &str, user_home: Option<&Path>) -> Result<PathBuf, StoredExportError> {
    #[cfg(unix)]
    if raw.starts_with("//") && !raw.starts_with("///") {
        // Exactly two leading slashes are system-defined and pathlib keeps
        // them. The sibling general helper normalizes them, so do not use it.
        return Err(StoredExportError::SkillPathUnavailable);
    }
    let mut path = super::aibom_paths::py_path(raw);
    if path.as_os_str().is_empty() {
        path.push(".");
    }
    let mut components = path.components();
    let Some(Component::Normal(tilde)) = components.next() else {
        return Ok(path);
    };
    let Some(name) = tilde.to_str().and_then(|name| name.strip_prefix('~')) else {
        return Ok(path);
    };
    let mut home = if name.is_empty() {
        user_home.map(Path::to_owned)
    } else {
        named_home(name)
    }
    .ok_or(StoredExportError::SkillPathUnavailable)?;
    home.extend(components);
    Ok(home)
}

#[cfg(unix)]
fn named_home(name: &str) -> Option<PathBuf> {
    // Same system user lookup as the caller's POSIX expanduser.
    nix::unistd::User::from_name(name).ok()??.dir.into()
}

#[cfg(not(unix))]
fn named_home(_name: &str) -> Option<PathBuf> {
    // A Windows user's profile may not be a sibling of the current profile.
    // Until the caller binds the Windows expansion, defer rather than guess.
    None
}

#[test]
fn existence_is_bound_to_the_report_caller_and_hides_unavailable_paths() {
    use serde_json::json;
    let directory = tempfile::tempdir().unwrap();
    let cwd = directory.path().join("cwd");
    let home = directory.path().join("home");
    fs::create_dir_all(&cwd).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(cwd.join("notes.md"), "Synthetic task notes").unwrap();
    fs::write(home.join("prefs.md"), "Synthetic preferences").unwrap();

    for (input, expected) in [
        (".", PathBuf::from(".")),
        ("notes.md", PathBuf::from("notes.md")),
        ("./notes.md", PathBuf::from("notes.md")),
        ("~/prefs.md", home.join("prefs.md")),
    ] {
        match observes(
            Some(&json!(input)),
            &cwd,
            Some(&home),
            ExistsErrors::Selective,
        )
        .unwrap()
        {
            StoredSkillObservation::Present(candidate) => assert_eq!(candidate, expected),
            _ => panic!("expected a present fixture"),
        }
    }
    for input in ["missing.md", "notes.md/missing.md", "file\0name"] {
        assert!(matches!(
            observes(
                Some(&json!(input)),
                &cwd,
                Some(&home),
                ExistsErrors::NotPresent
            ),
            Ok(StoredSkillObservation::Absent)
        ));
    }
    for unbound in ["~", "~/prefs.md"] {
        assert!(matches!(
            observes(Some(&json!(unbound)), &cwd, None, ExistsErrors::Selective),
            Err(StoredExportError::SkillPathUnavailable)
        ));
    }
    assert!(matches!(
        observes(
            Some(&json!("\u{001c}\u{001f}")),
            &cwd,
            Some(&home),
            ExistsErrors::Selective
        ),
        Ok(StoredSkillObservation::NotApplicable)
    ));
}

#[test]
fn caller_version_controls_non_missing_stat_errors() {
    let deny = io::Error::new(io::ErrorKind::PermissionDenied, "fixture");
    let absent = io::Error::new(io::ErrorKind::NotFound, "fixture");
    assert!(!missing(&deny, ExistsErrors::Selective));
    assert!(missing(&deny, ExistsErrors::NotPresent));
    assert!(missing(&absent, ExistsErrors::Selective));
}
