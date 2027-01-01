//! Authenticate a private review, then compare the decoded capture and reopen
//! the same artifact in the same executable. This session never issues a grant.
use crate::resident_query_driver::{emit, receive};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

pub(crate) const COMMAND: &str = "repair-review-session";
pub(crate) const FEATURE: &str = "repair-review-session-v1";
const LIMIT: usize = super::MAX_REQUEST_BYTES as usize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    path: String,
    guard_home: String,
    config_path: String,
    expected_sha256: String,
    inverse: bool,
}

impl Target {
    fn check(&self, mut reply: Value, finalize: bool) -> Result<Value, String> {
        let op = match (finalize, self.inverse) {
            (false, _) => "load_review_plan",
            (true, true) => "finalize_inverse_capture",
            (true, false) => "finalize_repair_plan",
        };
        let mut request = json!({
            "schema": super::SCHEMA,
            "op": op,
            "path": self.path,
            "guard_home": self.guard_home,
            "config_path": self.config_path,
            "expected_sha256": self.expected_sha256,
            "kind": if self.inverse { "inverse_request" } else { "repair_request" },
            "now_monotonic": reply["now"].as_f64().ok_or_else(super::invalid)?,
        });
        request["payload"] = reply["payload"].take();
        if finalize && self.inverse {
            request["review_context"] = reply["context"].take();
        }
        super::ask(request)
    }
}

pub(crate) fn run(mut input: impl BufRead, mut output: impl Write) -> Result<(), String> {
    let target: Target =
        serde_json::from_value(receive(&mut input, LIMIT)?).map_err(|_| super::invalid())?;
    emit(&mut output, json!({"request":{"op":"context"}}), LIMIT)?;
    let first = target.check(receive(&mut input, LIMIT)?, false)?;
    let result = if first["plan"].is_object() {
        emit(
            &mut output,
            json!({"request":{"op":"decode","answer":first}}),
            LIMIT,
        )?;
        // The decoded capture carries base64 snapshots. The ordinary 4 MiB
        // JSON string bound would reject a legitimate 4 MiB file after encoding.
        let capture = crate::resident_query_driver::receive_with(&mut input, LIMIT, |bytes| {
            crate::strict_json::parse_with_string_limit(bytes, 4 * super::MAX_SNAPSHOT.div_ceil(3))
        })?;
        target.check(capture, true)?
    } else {
        first
    };
    emit(&mut output, json!({"result":result}), LIMIT)
}
