//! What a boxed list would save over, asked again once its private copy is made.
//!
//! The hook judged the files that were there when it ran. Content that came
//! since is found here, before anything starts. Content that comes after the
//! copy was made keeps the copy from being carried back over it.
use super::super::{unavailable, Refusal};
use crate::hook_env_stamp::{
    collect_hook_execution_environment, dumps, environment_from, DecodedEnvironment,
};
use guard_command::pretool::windows_workspace::admitted;
use guard_command::pretool::{replaceable_saves, PathContext};
use guard_contracts::GuardExecutionEnvironmentV1;
use serde_json::Value;
use std::ffi::OsString;
use std::path::Path;

/// Refuses a list that would save over work Git does not call disposable.
pub(in super::super) fn spare_work(input: &Value) -> Result<(), Refusal> {
    let text = |name: &str| input[name].as_str();
    let spared = text("text")
        .zip(text("workspace"))
        .and_then(|(command, workspace)| {
            let chain = admitted(command, Path::new(workspace), text("home"), true)?.chain;
            let context = PathContext {
                home_dir: text("home"),
                guard_home: text("guard_home"),
                cwd: Some(workspace),
                ..PathContext::default()
            };
            let environment = stamped(&environment_from(session(std::env::vars_os())));
            replaceable_saves(&chain, context, environment.as_ref())
        });
    spared.map(drop).ok_or_else(|| {
        unavailable("The command would save over a file whose content would be lost.")
    })
}

/// The variables as Git for Windows reads them: `Path` is `PATH`, and the
/// user's profile is the home folder when no `HOME` is set.
fn session(variables: impl Iterator<Item = (OsString, OsString)>) -> Vec<(OsString, OsString)> {
    let mut named: Vec<_> = variables
        .map(|(name, value)| (name.to_ascii_uppercase(), value))
        .collect();
    let value = |wanted: &str| named.iter().find(|(name, _)| name == wanted);
    if value("HOME").is_none() {
        if let Some(home) = value("USERPROFILE").map(|(_, home)| home.clone()) {
            named.push(("HOME".into(), home));
        }
    }
    named
}

/// The session's environment as the hook is given it. Without one Git is not
/// asked, and a file with content counts as work.
fn stamped(environment: &DecodedEnvironment) -> Option<GuardExecutionEnvironmentV1> {
    let mut text = String::new();
    let value = collect_hook_execution_environment(environment);
    dumps(&value, true, environment.mapped, &mut text);
    serde_json::from_str(&text).ok()
}

#[cfg(test)]
#[path = "windows_box_saves_tests.rs"]
mod tests;
