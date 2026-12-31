//! Standalone scanner bridge for bounded Mach-O recognition on a local file.
//! A reply never carries file contents and does not grant safety assurance.

use std::fs;
use std::path::Path;

use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::scanner_packaged_binary::{inspect, PackagedBinary};
use crate::skill_identity_platform::{open_regular, opened_stat_key, stat_key};

pub(crate) const COMMAND: &str = "scanner-packaged-binary";
pub(crate) const FEATURE: &str = "native-scanner-packaged-binary-v1";
const SCHEMA: &str = "guard.scanner-packaged-binary.v1";
const MAX_PATH_BYTES: usize = 4096;
const MAX_WIRE_BYTES: usize = 32 * 1024;
const INVALID: &str = "invalid scanner packaged binary request";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    path: String,
}

/// Preserve the original before/open identity check and refuse a changed
/// file rather than reporting that a different file was inspected.
fn read(path: &Path) -> Option<PackagedBinary> {
    let before = fs::symlink_metadata(path).ok()?;
    if !before.is_file() || before.file_type().is_symlink() {
        return None;
    }
    let initial = stat_key(path, &before).ok()?;
    let mut file = open_regular(path).ok()?;
    let opened = file.metadata().ok()?;
    if !opened.is_file() || opened_stat_key(path, &file).ok()? != initial {
        return None;
    }
    let recognized = inspect(&mut file, opened.len())?;
    let after = fs::symlink_metadata(path).ok()?;
    if !after.is_file()
        || after.file_type().is_symlink()
        || stat_key(path, &after).ok()? != initial
        || opened_stat_key(path, &file).ok()? != initial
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
    let path = Path::new(&request.path);
    if request.schema != SCHEMA
        || request.path.len() > MAX_PATH_BYTES
        || request.path.contains('\0')
        || !path.is_absolute()
    {
        return Err(INVALID.into());
    }
    let result = read(path).map(|binary| {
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

    #[test]
    fn rejects_relative_unknown_or_unbound_fields() {
        for value in [
            json!({"schema":SCHEMA,"path":"relative"}),
            json!({"schema":SCHEMA,"path":"bad\0path"}),
            json!({"schema":"wrong","path":"relative"}),
            json!({"schema":SCHEMA,"path":"relative","binary":true}),
        ] {
            assert!(project(&serde_json::to_vec(&value).unwrap()).is_err());
        }
    }

    #[test]
    fn reports_only_request_binding_for_a_nonbinary() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture");
        fs::write(&path, "synthetic plain text").unwrap();
        let wire = serde_json::to_vec(&json!({"schema": SCHEMA, "path": path})).unwrap();
        let result = project(&wire).unwrap();
        assert_eq!(
            result,
            json!({"schema":SCHEMA,"request_sha256":hex::encode(Sha256::digest(&wire)),"binary":null})
        );
    }
}
