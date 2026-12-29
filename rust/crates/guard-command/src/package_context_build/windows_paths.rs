//! Windows paths in the POSIX path model the context build works on.
//!
//! Every path inside the build is a POSIX string, so containment, parent walks
//! and labels follow one set of rules on every platform. On Windows `C:\x\y`
//! is modelled as `/C:/x/y` and `\\server\share\x` as `/UNC:/server/share/x`.
//! Text is modelled where it enters the build ([`model`]) and turned back into
//! a native path right before a file is opened ([`native`]). Both are the
//! identity on Unix. The string work runs on every platform so its cases are
//! tested everywhere.

#[cfg(unix)]
pub(super) fn model(path: &str) -> Option<String> {
    Some(path.to_owned())
}

#[cfg(windows)]
pub(super) fn model(path: &str) -> Option<String> {
    model_windows(path)
}

#[cfg(unix)]
pub(super) fn native(path: &str) -> Option<String> {
    Some(path.to_owned())
}

#[cfg(windows)]
pub(super) fn native(path: &str) -> Option<String> {
    native_windows(path)
}

/// A path read against `cwd`'s drive or share when it starts with a single
/// separator, as Windows reads it.
#[cfg(unix)]
pub(super) fn model_from(path: &str, _cwd: &str) -> Option<String> {
    Some(path.to_owned())
}

/// A path read against `cwd`'s drive or share when it starts with a single
/// separator, as Windows reads it.
#[cfg(windows)]
pub(super) fn model_from(path: &str, cwd: &str) -> Option<String> {
    model_windows_from(path, cwd)
}

/// A local Git remote as this platform reads one, or `None` when the text is a
/// URL or an scp-like host.
#[cfg(unix)]
pub(super) fn local_remote(_url: &str) -> Option<String> {
    None
}

/// A local Git remote as this platform reads one, or `None` when the text is a
/// URL or an scp-like host.
#[cfg(windows)]
pub(super) fn local_remote(url: &str) -> Option<String> {
    local_remote_windows(url)
}

fn drive(text: &str) -> Option<char> {
    match text.as_bytes() {
        [letter, b':', ..] if letter.is_ascii_alphabetic() => {
            Some(char::from(letter.to_ascii_uppercase()))
        }
        _ => None,
    }
}

/// The model of a Windows path. Relative paths stay relative. `None` for
/// anything one model string cannot name: device and volume paths, a
/// drive-relative `C:x`, a rooted `\x` without its drive, and a component that
/// names a stream.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(super) fn model_windows(path: &str) -> Option<String> {
    if path.contains('\0') {
        return None;
    }
    let unified = path.replace('\\', "/");
    let (unified, verbatim) = if let Some(rest) = unified.strip_prefix("//?/UNC/") {
        (format!("//{rest}"), true)
    } else if let Some(rest) = unified.strip_prefix("//?/") {
        (rest.to_owned(), true)
    } else {
        (unified, false)
    };
    if verbatim && unified.split('/').any(changes_without_prefix) {
        return None;
    }
    if let Some(rest) = unified.strip_prefix("//") {
        let mut parts = rest.splitn(3, '/');
        let server = parts.next().unwrap_or_default();
        let share = parts.next().unwrap_or_default();
        if [server, share]
            .iter()
            .any(|part| part.is_empty() || matches!(*part, "." | ".." | "?") || part.contains(':'))
        {
            return None;
        }
        let tail = parts.next().unwrap_or_default();
        return (!tail.contains(':')).then(|| format!("/UNC:/{server}/{share}/{tail}"));
    }
    if let Some(letter) = drive(&unified) {
        let tail = &unified[2..];
        return (tail.starts_with('/') && !tail.contains(':')).then(|| format!("/{letter}:{tail}"));
    }
    (!verbatim && !unified.starts_with('/') && !unified.contains(':')).then_some(unified)
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(super) fn model_windows_from(path: &str, cwd: &str) -> Option<String> {
    let rooted = path.starts_with(['/', '\\']) && !path[1..].starts_with(['/', '\\', '?']);
    if !rooted {
        return model_windows(path);
    }
    if path.contains([':', '\0']) {
        return None;
    }
    let parts: Vec<&str> = cwd.split('/').skip(1).collect();
    let anchor = match parts.as_slice() {
        ["UNC:", server, share, ..] => format!("/UNC:/{server}/{share}"),
        [first, ..] if drive(first).is_some() => format!("/{first}"),
        _ => return None,
    };
    Some(format!("{anchor}{}", path.replace('\\', "/")))
}

/// `normpath` for a model path, where `..` stops at the drive or share as it
/// does on Windows instead of removing it.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(super) fn normpath_windows(path: &str) -> String {
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let anchor = if parts.first() == Some(&"UNC:") { 3 } else { 1 }.min(parts.len());
    let (anchor, rest) = parts.split_at(anchor);
    let below = super::fs::normpath(&format!("/{}", rest.join("/")));
    format!("/{}{}", anchor.join("/"), below)
}

/// Whether Windows reads a component differently once the `\\?\` prefix is
/// gone: it drops a closing dot or space and gives some names to devices.
fn changes_without_prefix(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or("").trim_end();
    let numbered = |name: &str| {
        stem.get(..3)
            .is_some_and(|start| start.eq_ignore_ascii_case(name))
            && stem.chars().count() == 4
            && stem.ends_with(|last: char| {
                last.is_ascii_digit() || matches!(last, '\u{b9}' | '\u{b2}' | '\u{b3}')
            })
    };
    matches!(part, "." | "..")
        || part.ends_with(['.', ' '])
        || ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
            .iter()
            .any(|name| stem.eq_ignore_ascii_case(name))
        || numbered("COM")
        || numbered("LPT")
}

/// The native spelling of an absolute model path. `None` when it names no
/// drive or share, or when a component would be read as something else.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(super) fn native_windows(path: &str) -> Option<String> {
    let mut parts = path
        .strip_prefix('/')?
        .split('/')
        .filter(|part| !part.is_empty());
    let first = parts.next()?;
    let mut text = if first == "UNC:" {
        format!("\\\\{}\\{}\\", parts.next()?, parts.next()?)
    } else {
        drive(first).filter(|_| first.len() == 2)?;
        format!("{first}\\")
    };
    let rest: Vec<&str> = parts.collect();
    text.push_str(&rest.join("\\"));
    // Only the drive's own colon may remain.
    let checked = if first == "UNC:" {
        text.as_str()
    } else {
        &text[2..]
    };
    let unsafe_part = rest.iter().any(|part| part.contains('\\'));
    (!unsafe_part && !checked.contains([':', '\0'])).then_some(text)
}

/// Git writes a Windows path into its configuration as `C:/x` or, escaped, as
/// `C:\\x`. A single letter before the colon is a drive, never an scp host.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(super) fn local_remote_windows(url: &str) -> Option<String> {
    if url.contains("://") {
        return None;
    }
    let plain = url.replace("\\\\", "\\");
    if drive(&plain).is_some() || plain.starts_with(['/', '\\']) {
        return Some(model_windows(&plain).unwrap_or(plain));
    }
    // A backslash cannot appear in a host, so this is a relative local path.
    plain.contains('\\').then(|| plain.replace('\\', "/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_paths_round_trip_through_the_model() {
        for (native, model) in [
            (r"C:\work\app", "/C:/work/app"),
            (r"c:/work/app", "/C:/work/app"),
            (r"\\?\C:\work\app", "/C:/work/app"),
            (r"C:\", "/C:/"),
            (r"\\server\share\app", "/UNC:/server/share/app"),
            (r"\\?\UNC\server\share\app", "/UNC:/server/share/app"),
            (r"sub\package.json", "sub/package.json"),
        ] {
            assert_eq!(model_windows(native).as_deref(), Some(model), "{native}");
        }
        assert_eq!(
            native_windows("/C:/work/app").as_deref(),
            Some(r"C:\work\app")
        );
        assert_eq!(native_windows("/C:").as_deref(), Some(r"C:\"));
        assert_eq!(
            native_windows("/UNC:/server/share/app").as_deref(),
            Some(r"\\server\share\app")
        );
    }

    #[test]
    fn paths_the_model_cannot_name_are_refused() {
        for path in [
            r"C:work",
            "C:",
            r"\work",
            "/C:/work",
            r"\\.\pipe\x",
            r"\\?\Volume{0}\x",
            r"\\?\GLOBALROOT\x",
            r"\\server",
            r"C:\work\file:stream",
            "file:stream",
            "C:\\a\0b",
            r"\\?\C:\work.\app",
            r"\\?\C:\work\app ",
            r"\\?\C:\work\..\app",
            r"\\?\C:\work\NUL.txt",
            r"\\?\C:\work\com1",
            r"\\?\UNC\server\share\app.",
        ] {
            assert_eq!(model_windows(path), None, "{path:?}");
        }
        for path in [
            "/",
            "/work/app",
            "/UNC:",
            "/UNC:/server",
            "/C:/a\\b",
            "/C:/a:b",
            "/C:/a\0b",
            "work",
        ] {
            assert_eq!(native_windows(path), None, "{path:?}");
        }
    }

    #[test]
    fn a_step_up_stops_at_the_drive_or_share() {
        for (path, expected) in [
            ("/C:/../project", "/C:/project"),
            ("/C:/a/../../b/./c", "/C:/b/c"),
            ("/C:", "/C:/"),
            (
                "/UNC:/server/share/../project",
                "/UNC:/server/share/project",
            ),
            ("/UNC:/server/share/a/../../..", "/UNC:/server/share/"),
        ] {
            assert_eq!(normpath_windows(path), expected, "{path}");
        }
    }

    #[test]
    fn a_rooted_path_takes_the_drive_or_share_of_the_working_directory() {
        assert_eq!(
            model_windows_from(r"\etc\npmrc", "/D:/work").as_deref(),
            Some("/D:/etc/npmrc")
        );
        assert_eq!(
            model_windows_from("/etc", "/UNC:/server/share/work").as_deref(),
            Some("/UNC:/server/share/etc")
        );
        assert_eq!(model_windows_from("/C:/etc", "/D:/work"), None);
        assert_eq!(model_windows_from(r"\??\C:\x", "/D:/work"), None);
        assert_eq!(
            model_windows_from(r"C:\x", "/D:/work").as_deref(),
            Some("/C:/x")
        );
    }

    #[test]
    fn a_drive_is_never_read_as_a_remote_host() {
        assert_eq!(
            local_remote_windows("C:/work/repo.git").as_deref(),
            Some("/C:/work/repo.git")
        );
        assert_eq!(
            local_remote_windows(r"c:\\work\\repo").as_deref(),
            Some("/C:/work/repo")
        );
        assert_eq!(
            local_remote_windows(r"\\\\server\\share\\repo").as_deref(),
            Some("/UNC:/server/share/repo")
        );
        assert_eq!(
            local_remote_windows(r"..\\upstream").as_deref(),
            Some("../upstream")
        );
        assert_eq!(local_remote_windows("git@example.test:org/repo.git"), None);
        assert_eq!(local_remote_windows("https://example.test/org/repo"), None);
        assert_eq!(local_remote_windows("../upstream"), None);
    }
}
