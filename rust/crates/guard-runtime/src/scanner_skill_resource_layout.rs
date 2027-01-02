//! Inspect optional skill resource directory types without reading their contents.
//! The result contains only ordered fixed directory names and finite dispositions.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;

pub(crate) const FEATURE: &str = "native-scanner-skill-resource-layout-v1";
pub(crate) const COMMAND: &str = "scanner-skill-resource-layout";
const SCHEMA: &str = "guard.scanner-skill-resource-layout.v1";
const INVALID: &str = "invalid skill resource layout request";
const MAX_ENTRIES: usize = 4096;
const MAX_DEPTH: usize = 32;
const DIRECTORIES: [&str; 3] = ["scripts", "references", "assets"];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Issue {
    NotDirectory,
    DirectoryLink,
    EntryLimit,
    LinkOrSpecial,
    NestingLimit,
    Unavailable,
}

#[cfg(unix)]
#[path = "scanner_skill_resource_layout_unix.rs"]
mod platform;

#[cfg(windows)]
#[path = "scanner_skill_resource_layout_windows.rs"]
mod platform;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    path_encoding: String,
    path_hex: String,
    was_absolute: bool,
}

fn layout(root: &Path, was_absolute: bool) -> Vec<Value> {
    DIRECTORIES
        .into_iter()
        .map(|name| {
            let issue = platform::inspect(&root.join(name), was_absolute);
            json!({"name":name,"issue":issue})
        })
        .collect()
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > 256 * 1024 {
        return Err(INVALID.into());
    }
    let request: Request = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if request.schema != SCHEMA || request.path_hex.len() > 131_072 {
        return Err(INVALID.into());
    }
    let root =
        crate::skill_identity_platform::decode_path_hex(&request.path_hex, &request.path_encoding)
            .map_err(|_| INVALID)?;
    if !root.is_absolute() {
        return Err(INVALID.into());
    }
    Ok(
        json!({"schema":SCHEMA,"request_sha256":hex::encode(Sha256::digest(bytes)),"directories":layout(&root, request.was_absolute)}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn reports_all_three_layouts_in_fixed_order_without_names() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap();
        fs::create_dir(path.join("scripts")).unwrap();
        fs::write(path.join("scripts").join("fixture.txt"), b"synthetic").unwrap();
        fs::write(path.join("assets"), b"synthetic").unwrap();
        assert_eq!(
            layout(&path, true),
            vec![
                json!({"name":"scripts","issue":null}),
                json!({"name":"references","issue":null}),
                json!({"name":"assets","issue":"not_directory"}),
            ]
        );
    }

    #[test]
    fn excessive_depth_does_not_hide_other_directory_issues() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap();
        let mut nested = path.join("scripts");
        for _ in 0..=MAX_DEPTH + 1 {
            fs::create_dir(&nested).unwrap();
            nested.push("d");
        }
        fs::write(path.join("references"), b"synthetic").unwrap();
        assert_eq!(
            layout(&path, true),
            vec![
                json!({"name":"scripts","issue":"nesting_limit"}),
                json!({"name":"references","issue":"not_directory"}),
                json!({"name":"assets","issue":null}),
            ]
        );
    }

    #[test]
    fn excessive_entries_are_partial() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap();
        let folder = path.join("assets");
        fs::create_dir(&folder).unwrap();
        for i in 0..=MAX_ENTRIES {
            fs::create_dir(folder.join(format!("f{i}"))).unwrap();
        }
        assert_eq!(layout(&path, true)[2]["issue"], "entry_limit");
    }

    #[cfg(unix)]
    #[test]
    fn outside_alias_and_nested_links_do_not_report_names_or_content() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap();
        let other = tempfile::tempdir().unwrap();
        symlink(other.path(), path.join("assets")).unwrap();
        fs::create_dir(path.join("scripts")).unwrap();
        symlink(
            other.path(),
            path.join("scripts").join("synthetic-private-name"),
        )
        .unwrap();
        let rows = layout(&path, true);
        assert_eq!(rows[0]["issue"], "link_or_special");
        assert_eq!(rows[2]["issue"], "not_directory");
        assert!(!serde_json::to_string(&rows)
            .unwrap()
            .contains("synthetic-private-name"));
    }
}
