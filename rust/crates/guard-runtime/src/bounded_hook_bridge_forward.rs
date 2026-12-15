//! Single-use fallback for a stored bounded hook. Only the config and the
//! optional marker are valid here, never a nested launcher or script.
use std::time::Duration;

use super::{config::MANAGED_MARKER, positive_seconds};
use crate::hook_env_stamp::dumps;
use crate::pyjson::{parse_mapping_lone_surrogates, PyVal};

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
    let parsed = parse_mapping_lone_surrogates(raw).ok()?;
    if parsed.mapped && parsed.collision {
        return None;
    }
    let PyVal::Dict(mut fields) = parsed.value else {
        return None;
    };
    let (_, timeout) = fields
        .iter_mut()
        .find(|(key, _)| key == "timeout_seconds")?;
    let left = positive_seconds(Some(timeout))?.checked_sub(elapsed)?;
    if left.is_zero() {
        return None;
    }
    *timeout = PyVal::Float(left.as_secs_f64());
    // Keep the reduced budget in the command a successor will inherit too.
    let mut config = String::new();
    dumps(&PyVal::Dict(fields), true, parsed.mapped, &mut config);
    let mut argv = vec![config];
    argv.extend_from_slice(trailing);
    Some(argv)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(args: &[&str]) -> Option<Vec<String>> {
        budgeted(&args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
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
            vec!["0", r#"{"timeout_seconds":1,"x":"\udcff\udb80\udc00"}"#],
        ] {
            assert!(project(&args).is_none());
        }
        for value in ["true", "-1", "0", "1e500", "NaN", "1e-30", "1e100"] {
            let config = format!(r#"{{"timeout_seconds":{value}}}"#);
            assert!(project(&["0", &config]).is_none());
        }
    }
}
