//! Read and admit the CLI's hook input before the review starts.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::bounded_hook_bridge::{read_hook_input_bounded, Input};
use crate::harness_attribution::runtime_hook_harness;
use crate::hook_env_stamp::HOOK_EXECUTION_ENVIRONMENT_KEY;
use crate::hook_payload_facts_op::{
    cli_admission_result, cli_environment_projection, CLI_EVENT_KEYS, HINT_MILLISECONDS,
    HINT_SECONDS,
};
use crate::pyjson::{parse_mapping_lone_surrogates, PyVal};

pub(crate) const COMMAND: &str = "hook-cli-input";
pub(crate) const FEATURE: &str = "native-hook-cli-input-v1";
pub(crate) const EVENT_FILE_FEATURE: &str = "native-hook-cli-event-file-v1";
pub(crate) const STDIN_COMMAND: &str = "hook-cli-stdin";
pub(crate) const STDIN_FEATURE: &str = "native-hook-cli-stdin-v1";
pub(crate) const STDIN_ADMISSION_COMMAND: &str = "hook-cli-stdin-admit";
pub(crate) const STDIN_ADMISSION_FEATURE: &str = "native-hook-cli-stdin-admit-v1";
pub(crate) const ATTRIBUTION_FEATURE: &str = "native-hook-cli-attribution-v1";
const STDIN_ENVIRONMENT: &str = "HOL_GUARD_HOOK_STDIN_ENVIRONMENT";
const STDIN_ATTRIBUTION: &str = "HOL_GUARD_HOOK_STDIN_ATTRIBUTION";
const MAX_STDIN_ATTRIBUTION_BYTES: usize = 2_048;
const MAX_STDIN_ENVIRONMENT_BYTES: usize = 12_000;
const MAX_PAYLOAD_BYTES: usize = 6 * 1024 * 1024;
const MAX_REQUEST_BYTES: usize =
    2 * MAX_PAYLOAD_BYTES + crate::hook_payload_facts_op::MAX_ADMISSION_BYTES;
const MAX_STDIN_WAIT_MILLIS: u64 = 10_000;

/// Only lookup values may leave the caller. Git configuration values are
/// presence markers. Everything else is bound by the local commitment.
fn environment_transport() -> Value {
    use crate::hook_env_stamp::{HARNESS_BOOKKEEPING_ENV, HOOK_HANDED_OFF_ENV, PAGER_NAMES};
    use guard_contracts::{LIBRARY_SEARCH_PATH_NAMES, MAX_INERT_GIT_CONFIG_ENVIRONMENT_ENTRIES};
    let slots = 0..MAX_INERT_GIT_CONFIG_ENVIRONMENT_ENTRIES;
    let mut lookup = vec![
        "PATH",
        "HOME",
        "HOMEDRIVE",
        "HOMEPATH",
        "USERPROFILE",
        "XDG_CONFIG_HOME",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_CONFIG_COUNT",
        "NODE_OPTIONS",
        "CARGO_HOME",
        "APPDATA",
    ];
    lookup.extend(PAGER_NAMES);
    lookup.extend_from_slice(LIBRARY_SEARCH_PATH_NAMES);
    let mut values = lookup.into_iter().map(String::from).collect::<Vec<_>>();
    values.extend(slots.clone().map(|i| format!("GIT_CONFIG_KEY_{i}")));
    json!({
        "key": HOOK_EXECUTION_ENVIRONMENT_KEY,
        "values": values,
        "presence": slots.map(|i| format!("GIT_CONFIG_VALUE_{i}")).collect::<Vec<_>>(),
        "libraries": LIBRARY_SEARCH_PATH_NAMES,
        "retain_empty": PAGER_NAMES,
        "omit": HARNESS_BOOKKEEPING_ENV.into_iter().chain([HOOK_HANDED_OFF_ENV]).collect::<Vec<_>>(),
        "lookup_ms": 250,
        "fallback": {
            "git_pager_disabled": false, "pager_disabled": false,
            "git_config_no_system": false, "library_search_paths": {}
        },
        "bindings": [["path", "PATH", "", true], ["home", "HOME", null, true], ["xdg_config_home", "XDG_CONFIG_HOME", null, false]]
    })
}

/// Select the reader before consuming a frame. Only a capture-only peer
/// needs a bundled upgrade, and neither reader can retry after reading.
pub(crate) fn transport() -> Value {
    use crate::hook_payload_facts_op as facts;
    json!({
        "environment": environment_transport(),
        "command": COMMAND,
        "feature": FEATURE,
        "event_file": EVENT_FILE_FEATURE,
        "stdin": STDIN_ADMISSION_COMMAND,
        "readers": [
            {"requires": STDIN_ADMISSION_FEATURE, "action": "read"},
            {"requires": STDIN_FEATURE, "action": "upgrade"}
        ],
        "max_payload": MAX_PAYLOAD_BYTES,
        "max_request": MAX_REQUEST_BYTES,
        "stdin_environment": STDIN_ENVIRONMENT,
        "max_environment": MAX_STDIN_ENVIRONMENT_BYTES,
        "admission": facts::CLI_ADMISSION_COMMAND,
        "admission_feature": facts::CLI_ADMISSION_FEATURE,
        "environment_feature": facts::CLI_ENVIRONMENT_FEATURE,
        "environment_request": facts::MAX_ADMISSION_BYTES,
        "attribution": {
            "feature": ATTRIBUTION_FEATURE,
            "stdin": STDIN_ATTRIBUTION,
            "markers": crate::harness_attribution::hook_markers(),
            "fallback": crate::harness_attribution::hook_attribution_plan()
        }
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    payload_json: Option<String>,
    event_file: Option<PathBuf>,
    execution_environment_inputs: Option<Value>,
    attribution: Option<Attribution>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attribution {
    requested_harness: String,
    markers: BTreeMap<String, String>,
}

impl Attribution {
    fn apply(&self, answer: &mut Value) {
        answer["resolved_harness"] =
            json!(runtime_hook_harness(&self.requested_harness, &self.markers));
    }
}

/// Read the caller's real stdin. The next CLI step admits the captured text
/// with the same request and environment facts as the compatibility path.
pub(crate) fn run_stdin(timeout_millis: &str) -> Result<String, String> {
    let millis = timeout_millis
        .parse::<u64>()
        .ok()
        .filter(|millis| (1..=MAX_STDIN_WAIT_MILLIS).contains(millis))
        .ok_or("hook_cli_stdin_invalid_budget")?;
    let deadline = Instant::now() + Duration::from_millis(millis);
    let Input::Read(bytes) = read_hook_input_bounded(deadline, MAX_PAYLOAD_BYTES) else {
        return Err("hook_cli_stdin_incomplete".to_owned());
    };
    decode_stdin(&bytes)
}

/// Capture the hook and return the same facts as the file or payload reader.
pub(crate) fn run_stdin_admission(timeout_millis: &str) -> Result<Value, String> {
    let execution_environment_inputs = match std::env::var(STDIN_ENVIRONMENT) {
        Ok(text) if text.len() <= MAX_STDIN_ENVIRONMENT_BYTES => {
            serde_json::from_str(&text).map_err(|_| "hook_cli_stdin_environment_invalid")?
        }
        Err(std::env::VarError::NotPresent) => None,
        _ => return Err("hook_cli_stdin_environment_invalid".to_owned()),
    };
    let attribution: Option<Attribution> = match std::env::var(STDIN_ATTRIBUTION) {
        Ok(text) if text.len() <= MAX_STDIN_ATTRIBUTION_BYTES => {
            Some(serde_json::from_str(&text).map_err(|_| "hook_cli_stdin_attribution_invalid")?)
        }
        Err(std::env::VarError::NotPresent) => None,
        _ => return Err("hook_cli_stdin_attribution_invalid".to_owned()),
    };
    let started = Instant::now();
    let text = run_stdin(timeout_millis)?;
    let capture_elapsed_ms = started
        .elapsed()
        .as_millis()
        .min(u128::from(MAX_STDIN_WAIT_MILLIS)) as u64;
    let mut answer = admit_text(text, execution_environment_inputs);
    answer["capture_elapsed_ms"] = json!(capture_elapsed_ms);
    if let Some(attribution) = attribution {
        attribution.apply(&mut answer);
    }
    Ok(answer)
}

fn decode_stdin(bytes: &[u8]) -> Result<String, String> {
    let too_large = || "hook_cli_stdin_too_large".to_owned();
    if bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(too_large());
    }
    let body = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let text = String::from_utf8_lossy(body);
    // Python's str.strip also recognizes the C0 information separators.
    let text =
        text.trim_matches(|ch: char| ch.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&ch));
    if text.len() > MAX_PAYLOAD_BYTES {
        return Err(too_large());
    }
    Ok(text.to_owned())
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
        (Some(text), None) => Ok(text),
        (None, Some(path)) => read_event_file(&path),
        _ => return Err("hook_cli_input_request_invalid".to_owned()),
    };
    let mut answer = match text {
        Ok(text) => admit_text(text, request.execution_environment_inputs),
        Err(error) => json!({ "input_error": error }),
    };
    if let Some(attribution) = request.attribution {
        attribution.apply(&mut answer);
    }
    Ok(answer)
}

fn admit_text(text: String, execution_environment_inputs: Option<Value>) -> Value {
    if text.len() > MAX_PAYLOAD_BYTES {
        return json!({ "input_error": "too_large" });
    }
    let (parsed, mapped) = if text.is_empty() {
        (PyVal::Null, false)
    } else {
        let Ok(parsed) = parse_mapping_lone_surrogates(&text) else {
            return json!({ "input_error": "invalid" });
        };
        (parsed.value, parsed.mapped)
    };
    let mut fields = Map::new();
    for name in CLI_EVENT_KEYS.into_iter().chain(["cwd"]) {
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
        execution_environment_inputs.and_then(cli_environment_projection)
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
    answer
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attribution_uses_transport_markers_before_answering_invalid_input() {
        for (markers, expected) in [
            (json!({"CURSOR_SESSION_ID": "1"}), "cursor"),
            (
                json!({"CURSOR_SESSION_ID": "1", "CLAUDE_CODE_ENTRYPOINT": "1"}),
                "claude-code",
            ),
        ] {
            let request = json!({
                "payload_json": "{",
                "attribution": {"requested_harness": "claude-code", "markers": markers},
            });
            let answer = run(request.to_string().as_bytes()).unwrap();
            assert_eq!(answer["resolved_harness"], expected);
            assert_eq!(answer["input_error"], "invalid");
        }
    }

    #[test]
    fn captured_admission_preserves_the_raw_limit_and_only_selects_absolute_cwd() {
        let root = std::env::current_dir().unwrap();
        for (cwd, selected) in [
            (json!(root), true),
            (json!("relative"), false),
            (json!(" "), false),
            (json!(true), false),
            (Value::Null, false),
        ] {
            let payload = json!({"cwd": cwd, "guard_remaining_ms": 30, "use_payload_cwd": true});
            let result = admit_text(payload.to_string(), None);
            assert_eq!(result["use_payload_cwd"], selected);
            assert_eq!(result["transport_seconds"], 0.03);
            assert_eq!(result["budget_seconds"], 0.1);
            assert_eq!(result["payload"], payload);
        }
    }

    #[test]
    fn cli_stdin_replaces_invalid_utf8_and_only_removes_the_first_bom() {
        assert_eq!(
            decode_stdin(b"\xef\xbb\xbf\x1c  caf\xc3\xa9 \xff\x1f").unwrap(),
            "café �"
        );
        assert_eq!(
            decode_stdin(b"\xef\xbb\xbf\xef\xbb\xbf{}").unwrap(),
            "\u{feff}{}"
        );
    }

    #[test]
    fn cli_stdin_refuses_input_above_the_admission_limit() {
        let full = vec![b'a'; MAX_PAYLOAD_BYTES];
        assert_eq!(decode_stdin(&full).unwrap().len(), MAX_PAYLOAD_BYTES);
        for oversized in [
            vec![b'a'; MAX_PAYLOAD_BYTES + 1],
            vec![0xff; MAX_PAYLOAD_BYTES],
        ] {
            assert_eq!(
                decode_stdin(&oversized).unwrap_err(),
                "hook_cli_stdin_too_large"
            );
        }
    }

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
