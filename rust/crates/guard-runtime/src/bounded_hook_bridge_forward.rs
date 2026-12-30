//! Single-use fallback for a stored bounded hook. Only the config and the
//! optional marker are valid here, never a nested launcher or script.
use std::fmt::Write;
use std::path::Path;
use std::time::Duration;

use super::{config::MANAGED_MARKER, positive_seconds};
use crate::hook_env_stamp::dumps;
use crate::pyjson::{escaped_code_points, parse_escaping_lone_surrogates, PyVal};

/// A frozen parent waits for this process. No installed executable needs
/// to be published under a directory supplied by the stored launcher.
/// Reject invalid homes before dispatch can read stdin or try recovery.
pub(super) fn frozen(args: &[String]) -> Option<Vec<String>> {
    let argv = budgeted(args)?;
    let parsed = crate::pyjson::parse_mapping_lone_surrogates(argv.first()?).ok()?;
    let home = parsed.value.get("guard_home")?.as_str()?;
    (!parsed.mapped && !home.contains('\0') && Path::new(home).is_absolute()).then_some(argv)
}

pub(super) fn budgeted(args: &[String]) -> Option<Vec<String>> {
    let [elapsed, raw, trailing @ ..] = args else {
        return None;
    };
    if !trailing.is_empty()
        && !matches!(trailing, [hash, marker] if hash == "#" && marker == MANAGED_MARKER)
    {
        return None;
    }
    let elapsed = Duration::from_nanos(elapsed.parse().ok()?);
    let mut argv = vec![config_with_budget(raw, elapsed, Duration::MAX)?];
    argv.extend_from_slice(trailing);
    Some(argv)
}

pub(super) fn config_with_budget(raw: &str, elapsed: Duration, cap: Duration) -> Option<String> {
    let PyVal::Dict(mut fields) = parse_escaping_lone_surrogates(raw).ok()? else {
        return None;
    };
    let (_, timeout) = fields
        .iter_mut()
        .find(|(key, _)| key == "timeout_seconds")?;
    let left = positive_seconds(Some(timeout))?
        .checked_sub(elapsed)?
        .min(cap);
    if left.is_zero() {
        return None;
    }
    *timeout = PyVal::Float(left.as_secs_f64());
    // Decode only surviving fields after duplicate keys have settled. A
    // discarded surrogate must not change a retained private-use character.
    let mut encoded = String::new();
    dumps(&PyVal::Dict(fields), false, false, &mut encoded);
    let mut config = String::new();
    for code in escaped_code_points(&encoded) {
        match char::from_u32(code) {
            Some(ch) => config.push(ch),
            None => write!(config, "\\u{code:04x}").ok()?,
        }
    }
    Some(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(args: &[&str]) -> Option<Vec<String>> {
        budgeted(&args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn frozen_validates_the_surviving_home_before_dispatch() {
        let home = if cfg!(windows) { r"C:\guard" } else { "/guard" };
        let raw = serde_json::json!({"guard_home": home, "timeout_seconds": 1}).to_string();
        let args = [
            "100000000".into(),
            raw.clone(),
            "#".into(),
            MANAGED_MARKER.into(),
        ];
        assert_eq!(frozen(&args), budgeted(&args));
        assert!(frozen(&args).is_some());
        assert!(frozen(&["0".into(), raw.clone(), "#".into(), "invalid".into()]).is_none());
        assert!(frozen(&["1000000000".into(), raw.clone()]).is_none());
        for invalid in [
            r#"null"#,
            r#""relative""#,
            r#""/bad\u0000home""#,
            r#""/bad\udcff""#,
        ] {
            let duplicate = format!(r#"{}, "guard_home":{invalid}}}"#, raw.trim_end_matches('}'));
            assert!(frozen(&["0".into(), duplicate]).is_none());
        }
    }

    #[test]
    fn subtracts_once_and_preserves_the_config_and_marker() {
        let raw = r#"{"timeout_seconds":9,"name":"\udcff","timeout_seconds":1}"#;
        let args = project(&["250000000", raw, "#", MANAGED_MARKER]).unwrap();
        assert_eq!(args[0], r#"{"timeout_seconds":0.75,"name":"\udcff"}"#);
        assert_eq!(&args[1..], &["#", MANAGED_MARKER]);
        assert!(project(&["1000000000", raw]).is_none());
        assert!(project(&["1000000001", raw]).is_none());
    }

    #[test]
    fn successor_inherits_only_the_remaining_time() {
        let raw = r#"{"timeout_seconds":4,"x":"\udcff","x":"\udb80\udc00"}"#;
        let result = config_with_budget(raw, Duration::ZERO, Duration::from_millis(500)).unwrap();
        assert_eq!(result, "{\"timeout_seconds\":0.5,\"x\":\"\u{f0000}\"}");
        assert!(config_with_budget(raw, Duration::ZERO, Duration::ZERO).is_none());
    }

    #[test]
    fn refuses_other_launcher_shapes_and_invalid_budgets() {
        let raw = r#"{"timeout_seconds":1}"#;
        for args in [
            vec![],
            vec!["0", raw, "#", "other"],
            vec!["0", raw, "#", MANAGED_MARKER, "extra"],
            vec!["0", "guard", "__guard-bounded-hook", raw],
            vec!["0", "python", "-I", "script", raw],
            vec!["-1", raw],
            vec!["0", "[]"],
            vec!["0", "{}"],
        ] {
            assert!(project(&args).is_none());
        }
        for value in ["true", "-1", "0", "1e500", "NaN", "1e-30", "1e100"] {
            let config = format!(r#"{{"timeout_seconds":{value}}}"#);
            assert!(project(&["0", &config]).is_none());
        }
    }
}
