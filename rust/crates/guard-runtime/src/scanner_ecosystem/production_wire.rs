//! Native-only scanner ecosystem request/receipt framing.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
pub const SCHEMA: &str = "guard.scanner-ecosystem.v1";
pub const FEATURE: &str = "native-scanner-ecosystem-v1";
pub const COMMAND: &str = "scanner-ecosystem";
const MAX_REQUEST: usize = 3 * 1024 * 1024;
const MAX_OUTPUT: usize = 32 * 1024 * 1024;
const PAGE: usize = 1_400_000;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    body: String,
    #[serde(default)]
    offset: usize,
}
fn fail() -> Value {
    json!({"schema":SCHEMA,"result":"unavailable"})
}
pub fn answer(bytes: &[u8]) -> Value {
    if bytes.len() > MAX_REQUEST {
        return fail();
    }
    let Ok(request) = serde_json::from_slice::<Request>(bytes) else {
        return fail();
    };
    if request.schema != SCHEMA {
        return fail();
    }
    let Ok(decoded) = STANDARD.decode(&request.body) else {
        return fail();
    };
    let Ok(body) = serde_json::from_slice::<Value>(&decoded) else {
        return fail();
    };
    if !body.is_object() {
        return fail();
    }
    let result = match body["op"].as_str() {
        Some("discover") => super::fs_discovery::run(&body),
        Some("full_discover") => super::fs_dedupe::run(&body),
        Some("parse") => super::fs_parse::run(&body),
        Some("dedupe") => Some(super::detect::dedupe(&body)),
        Some("wrapper_kind") => {
            let root = body["root"]
                .as_str()
                .and_then(super::path_codec::decode)
                .and_then(|p| std::fs::canonicalize(p).ok());
            let manifest = body["manifest_json"]
                .as_str()
                .and_then(super::raw_value::parse)
                .as_ref()
                .map(super::fs_discovery::py_value);
            root.zip(manifest)
                .map(|(r, m)| super::fs_dedupe::wrapper_kind(&r, &m))
        }
        _ => None,
    };
    let Some(mut result) = result else {
        return fail();
    };
    if let Some(package) = result.as_object_mut() {
        if package.contains_key("raw_manifest_json") {
            package.remove("raw_manifest");
        }
        if package.contains_key("component_manifests_json") {
            package.remove("component_manifests");
        }
    }
    if let Some(candidates) = result.as_array_mut() {
        for candidate in candidates {
            if let Some(row) = candidate.as_object_mut() {
                if row.contains_key("entry_json") {
                    row.remove("entry");
                }
            }
        }
    }
    let Ok(result) = serde_json::to_vec(&result) else {
        return fail();
    };
    if result.len() > MAX_OUTPUT || request.offset >= result.len() {
        return fail();
    }
    let end = result.len().min(request.offset.saturating_add(PAGE));
    json!({"schema":SCHEMA,"result":"page","start":request.offset,"next":end,"total":result.len(),
        "request_sha256":format!("{:x}",Sha256::digest(bytes)),"result_sha256":format!("{:x}",Sha256::digest(&result)),"data":STANDARD.encode(&result[request.offset..end])})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn codex_wrapper_kind_is_bound_to_large_manifest_observation() {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let dir = root.join(".codex-plugin");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(
            dir.join("plugin.json"),
            json!({"name":"valid","version":"1.0.0","description":"😀".repeat(250_000)})
                .to_string(),
        )
        .unwrap();
        let body = json!({"op":"parse","root":super::super::path_codec::encode(root.as_os_str()),"manifest":".codex-plugin/plugin.json","ecosystem":"codex","kind":"single-plugin"});
        let frame = serde_json::to_vec(
            &json!({"schema":SCHEMA,"body":STANDARD.encode(body.to_string()),"offset":0}),
        )
        .unwrap();
        let reply = answer(&frame);
        assert_eq!(reply["result"], "page");
        // The wrapper receipt, projected from the same full manifest, is
        // present without shipping the description in a second request.
        let result = super::super::fs_parse::run(&body).unwrap();
        assert_eq!(result["native_wrapper_kind"], "compatible");
    }
    #[test]
    fn large_escaped_marketplace_entry_fits_bounded_wire() {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let entry = json!({"name":"example","source":".","description":"\"".repeat(400_000)});
        let body = json!({"op":"parse","root":super::super::path_codec::encode(root.as_os_str()),"ecosystem":"claude","kind":"single-plugin","entry_json":entry.to_string(),"overlay":false});
        let frame = serde_json::to_vec(
            &json!({"schema":SCHEMA,"body":STANDARD.encode(body.to_string()),"offset":0}),
        )
        .unwrap();
        assert!(frame.len() < MAX_REQUEST);
        assert_eq!(answer(&frame)["result"], "page");
    }
}
