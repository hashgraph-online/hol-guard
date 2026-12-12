//! Read and admit the CLI's hook input before the review starts.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::hook_env_stamp::HOOK_EXECUTION_ENVIRONMENT_KEY;
use crate::hook_payload_facts_op::{
    cli_admission_result, cli_environment_projection, CLI_EVENT_KEYS, HINT_MILLISECONDS,
    HINT_SECONDS,
};
use crate::pyjson::{parse_mapping_lone_surrogates, PyVal};

pub(crate) const COMMAND: &str = "hook-cli-input";
pub(crate) const FEATURE: &str = "native-hook-cli-input-v1";
pub(crate) const EVENT_FILE_FEATURE: &str = "native-hook-cli-event-file-v1";
const MAX_PAYLOAD_BYTES: usize = 6 * 1024 * 1024;
const MAX_REQUEST_BYTES: usize = 2 * MAX_PAYLOAD_BYTES + 512 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    payload_json: Option<String>,
    event_file: Option<PathBuf>,
    execution_environment_inputs: Option<Value>,
}

fn read_event_file(path: &Path) -> Result<String, &'static str> {
    // This command runs with the caller's credentials, but its working
    // directory belongs to the runtime bundle.
    if !path.is_absolute() || !fs::metadata(path).is_ok_and(|metadata| metadata.is_file()) {
        return Err("unreadable");
    }
    let file = File::open(path).map_err(|_| "unreadable")?;
    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return Err("unreadable");
    }
    let mut bytes = Vec::new();
    file.take((MAX_PAYLOAD_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "unreadable")?;
    if bytes.len() > MAX_PAYLOAD_BYTES {
        return Err("too_large");
    }
    let text = String::from_utf8(bytes).map_err(|_| "invalid")?;
    if text.contains('\r') {
        return Ok(text.replace("\r\n", "\n").replace('\r', "\n"));
    }
    Ok(text)
}

pub(crate) fn run(input: impl Read) -> Result<Value, String> {
    let mut packet = Vec::new();
    input
        .take((MAX_REQUEST_BYTES + 1) as u64)
        .read_to_end(&mut packet)
        .map_err(|_| "hook_cli_input_request_unreadable".to_owned())?;
    if packet.len() > MAX_REQUEST_BYTES {
        return Err("hook_cli_input_request_too_large".to_owned());
    }
    let request: Request =
        serde_json::from_slice(&packet).map_err(|_| "hook_cli_input_request_invalid".to_owned())?;
    let text = match (request.payload_json, request.event_file) {
        (Some(text), None) => text,
        (None, Some(path)) => match read_event_file(&path) {
            Ok(text) => text,
            Err(error) => return Ok(json!({ "input_error": error })),
        },
        _ => return Err("hook_cli_input_request_invalid".to_owned()),
    };
    if text.len() > MAX_PAYLOAD_BYTES {
        return Ok(json!({ "input_error": "too_large" }));
    }
    let (parsed, mapped) = if text.is_empty() {
        (PyVal::Null, false)
    } else {
        let Ok(parsed) = parse_mapping_lone_surrogates(&text) else {
            return Ok(json!({ "input_error": "invalid" }));
        };
        (parsed.value, parsed.mapped)
    };
    let mut fields = Map::new();
    for name in CLI_EVENT_KEYS {
        if let Some(PyVal::Str(text)) = parsed.get(name) {
            fields.insert(name.to_owned(), Value::String(text.clone()));
        }
    }
    for name in [HINT_SECONDS, HINT_MILLISECONDS] {
        if let Some(value @ (PyVal::Int(_) | PyVal::Float(_))) = parsed.get(name) {
            if let Some(value) = value.to_json() {
                fields.insert(name.to_owned(), value);
            }
        }
    }
    let projected = if parsed.get(HOOK_EXECUTION_ENVIRONMENT_KEY).is_none() {
        request
            .execution_environment_inputs
            .and_then(cli_environment_projection)
    } else {
        None
    };
    let mut answer = cli_admission_result(&fields, projected);
    let payload = if parsed.as_dict().is_none() {
        Some(json!({}))
    } else if mapped {
        None
    } else {
        parsed.to_json()
    };
    if let Some(payload) = payload {
        answer["payload"] = payload;
    } else {
        // NaN and lone surrogates cannot travel as serde_json values. Preserve
        // their spelling for the compatibility transport.
        answer["payload_json"] = json!(text);
    }
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admits_the_raw_input_with_the_same_budget_and_event_precedence() {
        let raw = r#"{"event":"afterReadFile","event":"beforeShellExecution","hook_event_name":"Stop","guard_remaining_seconds":NaN,"guard_remaining_ms":800,"tool_input":{"text":"caf\u00e9"}}"#;
        let request = json!({
            "payload_json": raw,
            "execution_environment_inputs": { "PATH": "/usr/bin" },
        });
        let response = run(request.to_string().as_bytes()).unwrap();
        assert_eq!(response["event_name"], "PreToolUse");
        assert_eq!(response["budget_seconds"], 0.55);
        assert_eq!(response["payload_json"], raw);
        assert_eq!(response["execution_environment"]["path"], "/usr/bin");
    }

    #[test]
    fn admits_a_capture_and_keeps_an_existing_environment() {
        let raw =
            r#"{"hook_event_name":"PreToolUse","guard_execution_environment":{"path":"/bin"}}"#;
        let mut request = json!({
            "payload_json": raw,
            "execution_environment_inputs": { "PATH": "/usr/bin" },
        });
        let response = run(request.to_string().as_bytes()).unwrap();
        assert_eq!(
            response["payload"],
            serde_json::from_str::<Value>(raw).unwrap()
        );
        assert!(response.get("execution_environment").is_none());

        request["payload_json"] = json!("{");
        let unreadable_input = run(request.to_string().as_bytes()).unwrap();
        assert_eq!(unreadable_input["input_error"], "invalid");
    }

    #[test]
    fn reads_an_event_file_with_the_same_text_and_admission_as_the_cli() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("événement.json");
        let raw = "{\r\n\"hook_event_name\":\"PreToolUse\",\r\"guard_remaining_ms\":800,\"text\":\"café\",\"value\":NaN}";
        fs::write(&path, raw).unwrap();
        let request = json!({ "event_file": path });
        let answer = run(request.to_string().as_bytes()).unwrap();

        assert_eq!(answer["event_name"], "PreToolUse");
        assert_eq!(answer["budget_seconds"], 0.55);
        assert_eq!(
            answer["payload_json"],
            raw.replace("\r\n", "\n").replace('\r', "\n")
        );
    }

    #[test]
    fn rejects_inaccessible_invalid_and_oversized_event_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("event.json");
        let request = json!({ "event_file": path }).to_string();
        assert_eq!(
            run(request.as_bytes()).unwrap()["input_error"],
            "unreadable"
        );
        fs::write(&path, [0xff]).unwrap();
        assert_eq!(run(request.as_bytes()).unwrap()["input_error"], "invalid");
        File::create(&path)
            .unwrap()
            .set_len((MAX_PAYLOAD_BYTES + 1) as u64)
            .unwrap();
        assert_eq!(run(request.as_bytes()).unwrap()["input_error"], "too_large");

        let both = json!({ "event_file": path, "payload_json": "{}" }).to_string();
        assert_eq!(
            run(both.as_bytes()).unwrap_err(),
            "hook_cli_input_request_invalid"
        );
    }
}
