//! The settings a command put in front of a contained Python run
//! (`PYTHONHASHSEED=0 python3 - <<'PY'`), from the plan to the run itself.
//!
//! They travel as options of the launch, never through the launcher's own
//! environment: the run starts from a closed list of names, so a setting
//! left there would be dropped without a word.

use std::ffi::OsString;

use guard_command::pretool::windows_workspace::carried_python_setting;
use serde_json::Value;

pub(super) type Settings = Vec<(OsString, OsString)>;

/// The launch options for the import path and the `environment` of one planned
/// run, or `None` when the environment is not a plain object of text values.
pub(crate) fn options(run: &Value) -> Option<Vec<String>> {
    let mut options = Vec::new();
    if let Some(path) = run["python_path"].as_str() {
        options.extend(["--python-path".to_owned(), path.to_owned()]);
    }
    let environment = &run["environment"];
    if environment.is_null() {
        return Some(options);
    }
    for (name, value) in environment.as_object()? {
        options.extend([
            "--setting".to_owned(),
            format!("{name}={}", value.as_str()?),
        ]);
    }
    Some(options)
}

/// Adds one `NAME=VALUE` option. The planner's own rule is asked again, so a
/// launch cannot be handed a setting the planner would have refused, and a
/// name given twice is refused in any case, as Windows reads names.
pub(super) fn add(settings: &mut Settings, option: &str) -> Option<()> {
    let (name, value) = option.split_once('=')?;
    let known = settings
        .iter()
        .any(|(earlier, _)| earlier.eq_ignore_ascii_case(name));
    if known || !carried_python_setting(name, value) {
        return None;
    }
    settings.push((name.into(), value.into()));
    Some(())
}

/// Gives the run its settings, each in place of a value it had already.
pub(super) fn apply(environment: &mut Settings, settings: &[(OsString, OsString)]) {
    for (name, value) in settings {
        environment.retain(|(known, _)| !known.eq_ignore_ascii_case(name));
        environment.push((name.clone(), value.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::super::{parse, COMMAND};
    use super::*;
    use serde_json::json;

    #[test]
    fn a_plan_becomes_one_option_per_setting() {
        assert_eq!(options(&json!({"command": ["python"]})), Some(Vec::new()));
        let run = json!({
            "python_path": "src",
            "environment": {"PYTHONHASHSEED": "0", "TZ": "UTC"},
        });
        let expected = [
            "--python-path",
            "src",
            "--setting",
            "PYTHONHASHSEED=0",
            "--setting",
            "TZ=UTC",
        ];
        assert_eq!(options(&run), Some(expected.map(str::to_owned).to_vec()));
        assert_eq!(options(&json!({"environment": {"TZ": 1}})), None);
        assert_eq!(options(&json!({"environment": ["TZ=UTC"]})), None);
    }

    #[test]
    fn an_option_is_held_to_the_planners_rule_and_named_once() {
        let mut settings = Settings::new();
        assert_eq!(add(&mut settings, "PYTHONHASHSEED=0"), Some(()));
        assert_eq!(add(&mut settings, "SAMPLE_MODE=quick"), Some(()));
        for refused in [
            "PYTHONHASHSEED",
            "PYTHONHASHSEED=1",
            "sample_mode=slow",
            "PYTHONPATH=src",
            "PYTHONHOME=src",
            "PYTHONSTARTUP=a.py",
            "PATH=src",
            "SystemRoot=C:/x",
            "TEMP=src",
            "=x",
            "",
        ] {
            assert_eq!(add(&mut settings, refused), None, "{refused}");
        }
        assert_eq!(
            settings,
            [("PYTHONHASHSEED", "0"), ("SAMPLE_MODE", "quick")]
                .map(|(name, value)| (name.into(), value.into()))
        );
    }

    #[test]
    fn a_setting_takes_the_place_of_the_value_the_run_had() {
        let pair = |name: &str, value: &str| (OsString::from(name), OsString::from(value));
        let mut environment = vec![pair("lang", "C"), pair("PATH", "bin")];
        apply(
            &mut environment,
            &[pair("LANG", "en_US"), pair("PYTHONHASHSEED", "0")],
        );
        assert_eq!(
            environment,
            [
                pair("PATH", "bin"),
                pair("LANG", "en_US"),
                pair("PYTHONHASHSEED", "0")
            ]
        );
    }

    #[test]
    fn only_a_workspace_python_run_takes_settings() {
        let directory = tempfile::tempdir().unwrap();
        let workspace = std::fs::canonicalize(directory.path()).unwrap();
        let text = workspace.to_string_lossy().into_owned();
        let launch = |profile: Option<&str>, setting: &str, program: &str| {
            let mut arguments = vec![COMMAND.to_owned()];
            if let Some(profile) = profile {
                arguments.extend(["--profile".to_owned(), profile.to_owned()]);
            }
            arguments.extend(
                [
                    "--workspace",
                    &text,
                    "--cwd",
                    &text,
                    "--timeout-seconds",
                    "10",
                    "--setting",
                    setting,
                    "--",
                    program,
                    "-c",
                    "print(1)",
                ]
                .map(str::to_owned),
            );
            parse(&arguments)
        };
        let writes = Some(crate::windows_workspace::PROFILE);
        // The read-only evaluation profile never takes one, a workspace run
        // of another program does not, and a refused setting ends the parse.
        assert!(launch(None, "PYTHONHASHSEED=0", "python.exe").is_err());
        assert!(launch(writes, "PYTHONHASHSEED=0", "node.exe").is_err());
        assert!(launch(writes, "PYTHONHOME=src", "python.exe").is_err());
    }
}
