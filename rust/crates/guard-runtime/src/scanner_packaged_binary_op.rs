//! Standalone scanner bridge for bounded Mach-O recognition on a local file.
//! A reply never carries file contents and does not grant safety assurance.

use std::fs;
use std::path::Path;

use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::scanner_packaged_binary::{inspect, PackagedBinary};
use crate::skill_identity_platform::{decode_path_hex, open_regular, opened_stat_key, stat_key};

pub(crate) const COMMAND: &str = "scanner-packaged-binary";
pub(crate) const FEATURE: &str = "native-scanner-packaged-binary-v1";
const SCHEMA: &str = "guard.scanner-packaged-binary.v1";
const MAX_PATH_BYTES: usize = 65_536;
const MAX_WIRE_BYTES: usize = 256 * 1024;
const INVALID: &str = "invalid scanner packaged binary request";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    path_encoding: String,
    path_hex: String,
}

/// Preserve the original before/open identity check and refuse a changed
/// file rather than reporting that a different file was inspected.
fn read(path: &Path) -> Option<PackagedBinary> {
    let before = fs::symlink_metadata(path).ok()?;
    if !before.is_file() || before.file_type().is_symlink() {
        return None;
    }
    let initial = stat_key(path, &before).ok()?;
    // Resolve only the parent. A junction or link above the leaf can be
    // legitimate; the leaf itself must still be opened without following it.
    let resolved = fs::canonicalize(path.parent()?)
        .ok()?
        .join(path.file_name()?);
    let resolved_before = fs::symlink_metadata(&resolved).ok()?;
    if !resolved_before.is_file()
        || resolved_before.file_type().is_symlink()
        || stat_key(&resolved, &resolved_before).ok()? != initial
    {
        return None;
    }
    let mut file = open_regular(&resolved).ok()?;
    let opened = file.metadata().ok()?;
    if !opened.is_file() || opened_stat_key(&resolved, &file).ok()? != initial {
        return None;
    }
    let recognized = inspect(&mut file, opened.len())?;
    let after = fs::symlink_metadata(path).ok()?;
    if !after.is_file()
        || after.file_type().is_symlink()
        || stat_key(path, &after).ok()? != initial
        || opened_stat_key(&resolved, &file).ok()? != initial
    {
        return None;
    }
    Some(recognized)
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > MAX_WIRE_BYTES {
        return Err(INVALID.into());
    }
    let request: Request = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if request.schema != SCHEMA || request.path_hex.len() > MAX_PATH_BYTES * 2 {
        return Err(INVALID.into());
    }
    let path = decode_path_hex(&request.path_hex, &request.path_encoding).map_err(|_| INVALID)?;
    let result = read(&path).map(|binary| {
        json!({
            "format": binary.format,
            "architectures": binary.architectures,
            "code_signature_present": binary.code_signature_present,
        })
    });
    Ok(json!({
        "schema": SCHEMA,
        "request_sha256": hex::encode(Sha256::digest(bytes)),
        "binary": result,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(path: &Path) -> Value {
        #[cfg(unix)]
        let (encoding, bytes) = (
            "os_bytes",
            crate::skill_identity_platform::path_bytes(path.as_os_str()),
        );
        #[cfg(windows)]
        let (encoding, bytes) = {
            use std::os::windows::ffi::OsStrExt;
            (
                "utf16le",
                path.as_os_str()
                    .encode_wide()
                    .flat_map(u16::to_le_bytes)
                    .collect::<Vec<_>>(),
            )
        };
        json!({"schema": SCHEMA, "path_encoding": encoding, "path_hex": hex::encode(bytes)})
    }

    #[test]
    fn rejects_relative_unknown_or_unbound_fields() {
        let relative = wire(Path::new("relative"));
        let mut extra = relative.clone();
        extra["binary"] = json!(true);
        let mut invalid_encoding = relative.clone();
        invalid_encoding["path_encoding"] = json!("unknown");
        let mut oversized = relative.clone();
        oversized["path_hex"] = json!("00".repeat(MAX_PATH_BYTES + 1));
        for value in [relative, extra, invalid_encoding, oversized] {
            assert!(project(&serde_json::to_vec(&value).unwrap()).is_err());
        }
    }

    #[test]
    fn reports_only_request_binding_for_a_nonbinary() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture");
        fs::write(&path, "synthetic plain text").unwrap();
        let wire = serde_json::to_vec(&wire(&path)).unwrap();
        let result = project(&wire).unwrap();
        assert_eq!(
            result,
            json!({"schema":SCHEMA,"request_sha256":hex::encode(Sha256::digest(&wire)),"binary":null})
        );
    }
}
