//! Wires the shell shim into a harness whose shell is chosen through the
//! `env` object of its settings file (GSB-T047, ADR 0028).
//!
//! The harness profile decides: install and repair set the variable and
//! link the shim only when `harness_delivery::shim_selection` names the
//! harness. Otherwise, and on uninstall, they remove a value Guard set and
//! the links, so the harness keeps its hook rewrite. A value the person set
//! is never replaced or removed; with one in place the shim is not wired.
//!
//! A harness that reads its shell from the environment it starts in
//! (`ShellSwitch::Environment`, Grok) has no settings file to write. For it
//! `launch_environment` keeps the links in line with the profile: a harness
//! that is not selected loses a shim left from before, and one that is
//! selected is refused until a launch-environment writer exists, so the
//! checks list cannot turn on a route Guard cannot finish wiring.

use std::path::Path;

use guard_command::harness_delivery::{known_shell_selection, ShellSelection, ShellSwitch};

use super::files::{Doc, Object};
use super::{path_text, Ctx, Failure, Step};
use crate::pyjson::PyVal;

const NOT_OBJECT: &str = "The settings `env` value must be a JSON object to choose Guard's shell.";

/// Brings `payload`'s shell variable and the shim links for `harness` in
/// line with `selection`, linking the shim to `runtime`. Answers whether
/// `payload` changed.
pub(super) fn settings_env(
    ctx: &Ctx,
    harness: &str,
    payload: &mut Object,
    selection: Option<ShellSelection>,
    runtime: Option<&Path>,
) -> Step<bool> {
    let Some(ShellSelection {
        switch: ShellSwitch::SettingsEnv(name),
        ..
    }) = known_shell_selection(harness)
    else {
        return Ok(false);
    };
    let Some(folder) = shim_folder(ctx, harness) else {
        return Ok(false);
    };
    let owned = format!("{}/", path_text(&folder));
    let mut env = match payload.entries.iter().find(|(key, _)| key == "env") {
        Some((_, PyVal::Dict(entries))) => Some(Doc(entries.clone())),
        Some(_) => None,
        None => Some(Doc::default()),
    };
    let current = env.as_ref().and_then(|env| {
        env.0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    });
    let ours = matches!(current, Some(PyVal::Str(value)) if value.starts_with(&owned));
    let wanted = selection.is_some_and(|chosen| chosen.harness == harness)
        && !ctx.windows
        && (current.is_none() || ours);
    match (wanted, runtime, env.as_mut()) {
        (true, Some(runtime), Some(env)) => {
            let folder = link(ctx, harness, runtime)?;
            // Bash whatever the login shell: the box runs calls as POSIX
            // shell text (`shell_shim.rs`).
            env.set(name, PyVal::Str(path_text(&folder.join("bash"))));
            let value = PyVal::Dict(std::mem::take(&mut env.0));
            payload.set("env", value);
            Ok(true)
        }
        (true, _, None) => Err(Failure::Refusal(NOT_OBJECT.to_owned())),
        _ => {
            unlink(ctx, harness)?;
            let Some(env) = env.filter(|_| ours) else {
                return Ok(false);
            };
            let rest: Vec<_> = env.0.into_iter().filter(|(key, _)| key != name).collect();
            if rest.is_empty() {
                payload.entries.retain(|(key, _)| key != "env");
            } else {
                payload.set("env", PyVal::Dict(rest));
            }
            Ok(true)
        }
    }
}

/// Refuses a launch-environment harness that `selection` names, with no side
/// effect, so a caller can refuse before it reads anything or changes a file.
pub(super) fn launch_environment_check(
    ctx: &Ctx,
    harness: &str,
    selection: Option<ShellSelection>,
) -> Step<()> {
    let Some(ShellSelection {
        switch: ShellSwitch::Environment(name),
        ..
    }) = known_shell_selection(harness)
    else {
        return Ok(());
    };
    if selection.is_some_and(|chosen| chosen.harness == harness) && !ctx.windows {
        return Err(Failure::Refusal(format!(
            "Guard has no writer for `{name}` in {harness}'s launch environment yet; \
             its shell shim checks cannot pass before one exists."
        )));
    }
    Ok(())
}

/// Brings the shim links for a launch-environment harness in line with
/// `selection`. Answers whether a link was removed. Callers run it last, once
/// every other check has passed, so a refused operation leaves the links alone.
pub(super) fn launch_environment(
    ctx: &Ctx,
    harness: &str,
    selection: Option<ShellSelection>,
) -> Step<bool> {
    launch_environment_check(ctx, harness, selection)?;
    if !matches!(
        known_shell_selection(harness),
        Some(ShellSelection {
            switch: ShellSwitch::Environment(_),
            ..
        })
    ) {
        return Ok(false);
    }
    let Some(folder) = shim_folder(ctx, harness) else {
        return Ok(false);
    };
    let present = ctx.absolute(&folder).exists();
    unlink(ctx, harness)?;
    Ok(present)
}

fn shim_folder(ctx: &Ctx, harness: &str) -> Option<std::path::PathBuf> {
    #[cfg(unix)]
    return crate::shell_shim_links::folder(&ctx.absolute(&ctx.guard_home), harness);
    #[cfg(not(unix))]
    return Some(ctx.guard_home.join("shell").join(harness));
}

#[cfg(unix)]
fn link(ctx: &Ctx, harness: &str, runtime: &Path) -> Step<std::path::PathBuf> {
    crate::shell_shim_links::link(&ctx.absolute(&ctx.guard_home), harness, runtime)
        .map_err(|error| Failure::Os(error.to_string()))
}

#[cfg(not(unix))]
fn link(_: &Ctx, _: &str, _: &Path) -> Step<std::path::PathBuf> {
    Err(Failure::Refusal(
        "The shell shim needs a Unix host.".to_owned(),
    ))
}

#[cfg(unix)]
fn unlink(ctx: &Ctx, harness: &str) -> Step<()> {
    crate::shell_shim_links::unlink(&ctx.absolute(&ctx.guard_home), harness)
        .map_err(|error| Failure::Os(error.to_string()))
}

#[cfg(not(unix))]
fn unlink(_: &Ctx, _: &str) -> Step<()> {
    Ok(())
}

#[cfg(all(test, unix))]
#[path = "shell_shim_wiring_tests.rs"]
mod tests;
