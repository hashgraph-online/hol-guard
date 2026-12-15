//! Recover the OpenCode launch when the plugin's installed runtime path
//! stopped working. The isolated interpreter supplies only its own paths.
use std::path::Path;
use std::time::Duration;

pub(crate) const FEATURE: &str = "bounded-hook-bridge-opencode-forward-v1";
pub(crate) const TIMEOUT: i64 = 25;

pub(super) fn forwarded(args: &[String]) -> Option<Vec<String>> {
    let raw = std::env::var("HOL_GUARD_HOOK_ARGV").ok()?;
    config(args, &raw).map(|config| vec![config])
}

fn config(args: &[String], raw: &str) -> Option<String> {
    let [elapsed, python, root] = args else {
        return None;
    };
    let argv: Vec<String> = serde_json::from_str(raw).ok()?;
    let [guard, hook, home_flag, home, harness_flag, harness, workspace_flag, workspace, json] =
        argv.as_slice()
    else {
        return None;
    };
    if guard != "guard"
        || hook != "hook"
        || home_flag != "--guard-home"
        || harness_flag != "--harness"
        || harness != "opencode"
        || workspace_flag != "--workspace"
        || json != "--json"
        || [python, root, home]
            .iter()
            .any(|path| !Path::new(path).is_absolute() || path.contains('\0'))
        || workspace.contains('\0')
    {
        return None;
    }
    let elapsed = Duration::from_nanos(elapsed.parse().ok()?);
    let remaining = Duration::from_secs(TIMEOUT as u64).checked_sub(elapsed)?;
    if remaining.is_zero() {
        return None;
    }
    Some(
        serde_json::json!({
            "python_executable": python,
            "package_root": root,
            "guard_home": home,
            "cli_args": argv,
            "harness": harness,
            "timeout_seconds": remaining.as_secs_f64(),
        })
        .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bounded_hook_bridge::parse_launch_config;

    #[test]
    fn fallback_preserves_workspace_and_charges_discovery_time() {
        let root = std::env::current_dir().unwrap().display().to_string();
        let python = std::env::current_exe().unwrap().display().to_string();
        let args = ["250000000".to_owned(), python.clone(), root.clone()];
        let argv = serde_json::json!([
            "guard",
            "hook",
            "--guard-home",
            root,
            "--harness",
            "opencode",
            "--workspace",
            "é/--guard-home",
            "--json"
        ]);
        let raw = config(&args, &argv.to_string()).unwrap();
        let parsed = parse_launch_config(&raw, false).unwrap();
        assert_eq!(parsed.harness, "opencode");
        assert_eq!(parsed.guard_home, Path::new(&root));
        assert_eq!(
            parsed.start_command,
            crate::hook_process_spawn::isolated_daemon_start_command(
                &python,
                Path::new(&root),
                Path::new(&root),
                None,
            )
        );
        assert_eq!(parsed.timeout, Duration::from_millis(24750));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&raw).unwrap()["cli_args"],
            argv
        );
        for (index, wrong) in [
            (0, "hook"),
            (3, "relative"),
            (5, "other"),
            (7, "\0"),
            (8, "--home"),
        ] {
            let mut bad = argv.clone();
            bad[index] = wrong.into();
            assert!(config(&args, &bad.to_string()).is_none());
        }
        for elapsed in ["-1", "25000000000", "25000000001"] {
            let mut expired = args.clone();
            expired[0] = elapsed.to_owned();
            assert!(config(&expired, &argv.to_string()).is_none());
        }
        assert!(config(&args[..2], &argv.to_string()).is_none());
        assert!(config(&args, "[]").is_none());
        assert!(config(&args, "{}").is_none());
    }
}
