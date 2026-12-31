//! Request-bound Plugin Kit response envelope.
use crate::{handle, Request};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub(crate) fn run(bytes: &[u8]) -> Value {
    let result = serde_json::from_slice::<Request>(bytes)
        .map_err(|_| "plugin_kit_request_invalid".to_owned())
        .and_then(|request| {
            let scanner = matches!(
                &request,
                Request::Conformance {
                    scanner_package_index: Some(_),
                    ..
                }
            );
            let mut result = handle(request)?;
            if scanner {
                result["request_sha256"] = json!(format!("{:x}", Sha256::digest(bytes)));
            }
            Ok(result)
        });
    match result {
        Ok(result) => json!({"ok": true, "result": result}),
        Err(error) => json!({"ok": false, "error": error}),
    }
}
