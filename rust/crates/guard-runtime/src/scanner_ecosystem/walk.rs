//! Candidate name enumeration only; no trusted file read or verdict.
use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
};
const IGNORED: &[&str] = &[
    "node_modules",
    ".git",
    ".venv",
    "venv",
    "dist",
    "__pycache__",
];
fn key(value: &OsStr) -> Vec<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let mut bytes = value.as_bytes();
        let mut out = Vec::new();
        while !bytes.is_empty() {
            match std::str::from_utf8(bytes) {
                Ok(text) => {
                    out.extend(text.chars().map(u32::from));
                    break;
                }
                Err(error) => {
                    let size = error.valid_up_to();
                    out.extend(
                        std::str::from_utf8(&bytes[..size])
                            .expect("validated prefix")
                            .chars()
                            .map(u32::from),
                    );
                    out.push(0xdc00 + u32::from(bytes[size]));
                    bytes = &bytes[size + 1..];
                }
            }
        }
        out
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        char::decode_utf16(value.encode_wide())
            .map(|item| {
                item.map(u32::from)
                    .unwrap_or_else(|error| u32::from(error.unpaired_surrogate()))
            })
            .collect()
    }
    #[cfg(not(any(unix, windows)))]
    value.to_string_lossy().chars().map(u32::from).collect()
}
fn matches(name: &OsStr, pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let name = key(name);
    if let Some(suffix) = pattern.strip_prefix('*') {
        return !suffix.contains(['*', '?', '['])
            && name.ends_with(&suffix.chars().map(u32::from).collect::<Vec<_>>());
    }
    name == pattern.chars().map(u32::from).collect::<Vec<_>>()
}
fn within(root: &Path, candidate: &Path) -> bool {
    fs::canonicalize(candidate).is_ok_and(|v| v.starts_with(root))
}
pub fn walk(root: &Path, base: &Path, pattern: &str, dirs: bool) -> Vec<PathBuf> {
    walk_with(root, base, pattern, dirs, |p| fs::read_dir(p))
}
fn walk_with(
    root: &Path,
    base: &Path,
    pattern: &str,
    dirs: bool,
    read_dir: impl Fn(&Path) -> std::io::Result<fs::ReadDir>,
) -> Vec<PathBuf> {
    let Ok(root) = fs::canonicalize(root) else {
        return vec![];
    };
    let Ok(meta) = fs::symlink_metadata(base) else {
        return vec![];
    };
    if meta.file_type().is_symlink() || !meta.is_dir() || !within(&root, base) {
        return vec![];
    }
    let mut pending: Vec<PathBuf> = vec![base.into()];
    let mut output = Vec::new();
    while let Some(current) = pending.pop() {
        if !within(&root, &current)
            || !fs::symlink_metadata(&current)
                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        {
            continue;
        }
        let Ok(entries) = read_dir(&current) else {
            continue;
        };
        let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
        entries.sort_by_key(|e| key(&e.file_name()));
        for entry in entries {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_symlink() {
                continue;
            }
            let path = entry.path();
            if kind.is_dir() {
                if IGNORED.iter().any(|n| entry.file_name() == *n) || !within(&root, &path) {
                    continue;
                }
                if dirs && matches(&entry.file_name(), pattern) {
                    output.push(path)
                } else {
                    pending.push(path)
                }
            } else if !dirs
                && kind.is_file()
                && within(&root, &path)
                && matches(&entry.file_name(), pattern)
            {
                output.push(path)
            }
        }
    }
    output.sort_by_key(|p| key(p.as_os_str()));
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unreadable_directory_does_not_hide_readable_neighbor() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        for dir in ["blocked", "good"] {
            let p = root.join(dir).join(".codex-plugin");
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("plugin.json"), "{}").unwrap();
        }
        let entries = walk_with(&root, &root, "plugin.json", false, |p| {
            if p == root.join("blocked") {
                Err(std::io::ErrorKind::PermissionDenied.into())
            } else {
                fs::read_dir(p)
            }
        });
        assert_eq!(entries, [root.join("good/.codex-plugin/plugin.json")]);
    }
}
