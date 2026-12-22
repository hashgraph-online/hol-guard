//! The environment a contained run starts with.

use super::*;

/// The environment the native filter leaves a contained run started from
/// `cwd` in `workspace`: a private home and temporary directory under
/// `private_root`, any linked `user_site_root`, and `settings` exported over
/// the process environment. `PYTHONPATH` and `VIRTUAL_ENV` keep the host's
/// spelling, `~` expanded, as Guard's own sink hands them over.
pub(in super::super) fn restricted_environment(
    workspace: &str,
    cwd: &str,
    private_root: &str,
    allowed_executables: &[String],
    user_site_root: Option<&str>,
    settings: &[(String, String)],
) -> Outcome<BTreeMap<String, String>> {
    let pythonpath = |value: &str| {
        value
            .split(':')
            .map(|item| {
                if item.is_empty() {
                    String::new()
                } else {
                    py_normal(&expand_user(item))
                }
            })
            .collect::<Vec<_>>()
            .join(":")
    };
    // What the run inherited (the harness's own hooks included) is filtered
    // leniently; only a `PYTHONPATH` the command sets itself can refuse it.
    let mut source: Map<String, Value> = Map::new();
    let mut inherited_pythonpath = None;
    for (name, value) in environment() {
        match name.as_str() {
            "PYTHONPATH" => inherited_pythonpath = Some(pythonpath(&value)),
            "VIRTUAL_ENV" => {
                source.insert(name, Value::String(py_normal(&expand_user(&value))));
            }
            _ => {
                source.insert(name, Value::String(value));
            }
        }
    }
    for (name, value) in settings.iter().cloned() {
        let value = match name.as_str() {
            "PYTHONPATH" => pythonpath(&value),
            "VIRTUAL_ENV" => py_normal(&expand_user(&value)),
            _ => value,
        };
        source.insert(name, Value::String(value));
    }
    let launch_environment = native(
        "environment",
        json!({
            "source": source,
            "workspace": workspace,
            "cwd": cwd,
            "private_home": format!("{private_root}/home"),
            "private_tmp": format!("{private_root}/tmp"),
            "allowed_executables": allowed_executables,
            "user_site_root": user_site_root,
            "inherited_pythonpath": inherited_pythonpath,
        }),
    )?;
    match launch_environment {
        Value::Object(entries) => entries
            .into_iter()
            .map(|(name, value)| Some((name, value.as_str()?.to_owned())))
            .collect::<Option<_>>(),
        _ => None,
    }
    .ok_or_else(|| {
        Failure::new(
            SANDBOX_UNAVAILABLE,
            "Invalid native restricted environment reply.",
        )
    })
}

/// Point a run at what its session shares: one temporary directory, and the
/// tool caches the run would otherwise keep in its private directory. A run
/// that fetches packages seeds those caches from the host's by copy-on-write,
/// so a package the host already fetched installs without the network.
pub(in super::super) fn session_environment(
    tmp: &Path,
    home: &Path,
    guard_home: &Path,
    argv: &[String],
    workspace: &Path,
    environment: &mut BTreeMap<String, String>,
) {
    let text = tmp.to_string_lossy().into_owned();
    for name in ["TMPDIR", "TMP", "TEMP"] {
        environment.insert(name.into(), text.clone());
    }
    let caches = guard_command::contained_cache_seed::session_caches(tmp);
    // Only a cache the run already keeps in the box moves to the session.
    if !caches.iter().any(|(key, _)| environment.contains_key(*key)) {
        return;
    }
    guard_command::contained_cache_seed::seed(tmp, home, guard_home, argv, workspace);
    #[cfg(unix)]
    refill_spares(guard_home, home);
    for (key, path) in caches {
        if let Some(value) = environment.get_mut(key) {
            *value = path.to_string_lossy().into_owned();
        }
    }
}

/// Start a background refill of the spare caches when one is missing or old.
/// The run never waits for it: it has its own process group and no streams,
/// runs at low priority, and ends itself after its time limit.
#[cfg(unix)]
fn refill_spares(guard_home: &Path, home: &Path) {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    if !guard_command::contained_cache_spare::needs_refill(guard_home, home) {
        return;
    }
    let Ok(runtime) = std::env::current_exe() else {
        return;
    };
    // Only the runtime knows the command; a test binary does not.
    let named = runtime.file_name().and_then(|name| name.to_str());
    if !named.is_some_and(|name| name.starts_with("hol-guard-runtime")) {
        return;
    }
    // A refill that cannot start only leaves the next session without a spare.
    let _ = Command::new("/usr/bin/nice")
        .args(["-n", "19"])
        .arg(runtime)
        .arg(guard_command::contained_cache_spare::COMMAND)
        .args([guard_home, home])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn();
}

#[cfg(test)]
#[path = "contained_workspace_sink_environment_tests.rs"]
mod tests;
