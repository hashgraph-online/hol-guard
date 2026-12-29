//! Normalize the optional host hook facts before the full resident binding
//! check. This is the former Python projection, not a new admission rule.

use serde_json::Value;
use std::collections::BTreeMap;

use crate::direct_lane::{
    harness_postures_valid, integrity_fields_valid, sink_arguments_valid,
    DIRECT_LANE_MAX_HARNESS_KEY_BYTES, DIRECT_LANE_MAX_HARNESS_POSTURES,
    DIRECT_LANE_MAX_INTEGRITY_KEY_B64_BYTES, DIRECT_LANE_MAX_INTEGRITY_KEY_ID_BYTES,
    DIRECT_LANE_MAX_PATH_BYTES, DIRECT_LANE_MAX_SINK_ARGS, DIRECT_LANE_MAX_SINK_ARG_BYTES,
};

/// Transport bounds for a publisher collecting facts before it selects a runtime.
pub fn direct_lane_hook_observation_limits() -> Value {
    let encoded_limit = DIRECT_LANE_MAX_INTEGRITY_KEY_B64_BYTES;
    serde_json::json!({
        "path_bytes": DIRECT_LANE_MAX_PATH_BYTES,
        "postures": DIRECT_LANE_MAX_HARNESS_POSTURES,
        "harness_bytes": DIRECT_LANE_MAX_HARNESS_KEY_BYTES,
        "sink_args": DIRECT_LANE_MAX_SINK_ARGS,
        "argument_bytes": DIRECT_LANE_MAX_SINK_ARG_BYTES,
        "encoded_key_bytes": encoded_limit,
        "raw_key_bytes": encoded_limit * 3 / 4,
        "key_id_bytes": DIRECT_LANE_MAX_INTEGRITY_KEY_ID_BYTES,
    })
}

/// Python's prior lexical path observation, before Rust's independent
/// platform path validation. In particular Python 3.12 on Windows regarded
/// a single slash as absolute; the full Rust binding then refused it.
/// Preserve that sequence instead of silently omitting a formerly fatal
/// path and admitting other capabilities. The host reports only its
/// interpreter's single-root convention, not an individual path verdict.
fn host_path_valid(path: &str, windows: bool, single_root_absolute: bool) -> bool {
    if path.is_empty() || path.len() > DIRECT_LANE_MAX_PATH_BYTES || path.contains('\0') {
        return false;
    }
    if !windows {
        return path.starts_with('/');
    }
    let prefix: Vec<_> = path
        .chars()
        .take(3)
        .map(|ch| if ch == '/' { '\\' } else { ch })
        .collect();
    (single_root_absolute && prefix.first() == Some(&'\\'))
        || prefix.starts_with(&['\\', '\\'])
        || prefix.get(1..3) == Some(&[':', '\\'][..])
}

/// Omit only unusable optional hook facts as the previous publisher did.
/// The complete direct-lane binding must still pass its existing validation,
/// including strict Rust absolute paths, readiness leases, and evidence
/// consumer ownership. This function never changes those other facts.
pub fn normalize_direct_lane_hook_observations(
    lane: &mut Value,
    single_root_absolute: bool,
) -> Option<()> {
    let fields = lane.as_object_mut()?;
    let path_valid = |path: &str| host_path_valid(path, cfg!(windows), single_root_absolute);
    if fields
        .get("home_dir")
        .is_some_and(|value| !value.as_str().is_some_and(path_valid))
    {
        fields.remove("home_dir");
    }
    if fields.get("harness_postures").is_some_and(|value| {
        !serde_json::from_value::<BTreeMap<String, String>>(value.clone())
            .ok()
            .is_some_and(|postures| harness_postures_valid(&postures))
    }) {
        fields.remove("harness_postures");
    }
    if fields.get("contained_sink_command").is_some_and(|value| {
        !serde_json::from_value::<Vec<String>>(value.clone())
            .ok()
            .is_some_and(|argv| sink_arguments_valid(&argv) && path_valid(&argv[0]))
    }) {
        fields.remove("contained_sink_command");
    }
    if !fields
        .get("integrity_key_b64")
        .and_then(Value::as_str)
        .zip(fields.get("integrity_key_id").and_then(Value::as_str))
        .is_some_and(|(encoded, id)| integrity_fields_valid(encoded, id))
    {
        fields.remove("integrity_key_b64");
        fields.remove("integrity_key_id");
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_path_observation_matches_both_windows_python_conventions() {
        for (path, legacy, modern) in [
            (r"C:\guard", true, true),
            ("C:/guard", true, true),
            ("C:relative", false, false),
            (r"\rooted", true, false),
            ("/rooted", true, false),
            (r"\\server\share", true, true),
            ("//server/share", true, true),
            ("é:/path", true, true),
            ("relative", false, false),
            ("", false, false),
            ("C:/bad\0name", false, false),
        ] {
            assert_eq!(host_path_valid(path, true, true), legacy, "{path}");
            assert_eq!(host_path_valid(path, true, false), modern, "{path}");
        }
        for (path, valid) in [
            ("/tmp", true),
            ("//tmp", true),
            ("C:/guard", false),
            ("relative", false),
            ("/bad\0", false),
        ] {
            assert_eq!(host_path_valid(path, false, false), valid);
        }
    }
}
