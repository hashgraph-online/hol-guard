//! The environment a read-only Node run starts with.
//!
//! The caller's Node preloads and search paths are not repository input, so
//! they never reach the run. The one exception is a `NODE_OPTIONS` the
//! command itself wrote in front of the runner: the review already read
//! that value as inert and projected it away, so the run has to carry it
//! or it does work the caller did not ask for. Guard's own options stay in
//! front of it. On Linux, Guard's own sink also learns whether the planned
//! runtime takes `--disable-wasm-trap-handler`, and sets that one option when
//! it does (Bun, which runs no V8, never does): WebAssembly's trap handler
//! reserves a virtual cage larger than the run's memory limits allow. The
//! image itself says so, and reading it starts nothing. Only a runtime whose
//! image does not say is asked for its help, under the same read-only sandbox.
//! Preparing that sandbox costs as much as preparing the run, so it is the
//! exception. The runtime's help is read only once the resident allows it from
//! every directory the run touches, and nothing in the repository or the
//! caller's `NODE_OPTIONS` is read as a capability.
//! A Vitest run or a build starts a transform image under Vitest's route,
//! so that route admits the help too. This replays that step.

use std::process::{Command, Stdio};

use super::*;

#[path = "contained_readonly_node_image.rs"]
mod image;

const WASM_TRAP_OPTION: &[u8] = b"--disable-wasm-trap-handler";
const PROBE_SECONDS: u64 = 10;

/// Settle `environment` for `plan`'s Node run, which `payload` asked for.
/// The help probe's private directory goes when the probe ends.
pub(in super::super) fn settle(
    payload: &Map<String, Value>,
    workspace: &Path,
    authority: &Authority<'_>,
    plan: &ReadonlyPlan,
    environment: &mut BTreeMap<String, String>,
    signals: &process::Signals,
    timeout: u64,
) -> Outcome<()> {
    environment.remove("NODE_OPTIONS");
    environment.remove("NODE_PATH");
    if plan.backend == backend::BUBBLEWRAP {
        settle_wasm_trap_option(
            payload,
            workspace,
            authority,
            plan,
            environment,
            signals,
            timeout,
        )?;
    }
    carry_written_options(plan, environment);
    Ok(())
}

/// Set `--disable-wasm-trap-handler` when the planned runtime takes it: by
/// its image, or else asked under the same read-only sandbox the run gets.
fn settle_wasm_trap_option(
    payload: &Map<String, Value>,
    workspace: &Path,
    authority: &Authority<'_>,
    plan: &ReadonlyPlan,
    environment: &mut BTreeMap<String, String>,
    signals: &process::Signals,
    timeout: u64,
) -> Outcome<()> {
    // Bun runs no V8, so it has no such option and nothing to ask it.
    if Path::new(&plan.executable).file_name() == Some("bun".as_ref()) {
        return Ok(());
    }
    if let Some(offered) = image::offers_wasm_trap_option(Path::new(&plan.executable)) {
        if offered {
            set_wasm_trap_option(environment);
        }
        return Ok(());
    }
    let help = vec![plan.executable.clone(), "--help".to_owned()];
    let mut contexts = vec![path_text(workspace)?];
    if !contexts.contains(&plan.cwd) {
        contexts.push(plan.cwd.clone());
    }
    for directory in &contexts {
        let asked = with_command(payload, &help, Some(directory));
        let response = authority
            .authorize(&asked)
            .ok_or_else(|| Failure::unauthorized_at("node_probe_receipt_missing"))?;
        if !allowed(&response, transform(plan)) {
            return Err(Failure::unauthorized_at("node_probe_not_allowed"));
        }
    }
    let helper = ReadonlyPlan {
        profile_version: NODE_TEST_PROFILE.to_owned(),
        backend: plan.backend.clone(),
        backend_executable: plan.backend_executable.clone(),
        workspace: plan.workspace.clone(),
        cwd: plan.cwd.clone(),
        executable: plan.executable.clone(),
        command: help,
        allowed_executables: plan.allowed_executables.clone(),
        read_only_roots: Vec::new(),
        output_roots: Vec::new(),
        denied_capabilities: plan.denied_capabilities.clone(),
        user_site_root: None,
        settings: plan.settings.clone(),
    };
    let private = private_root()?;
    signals.clean_up(private.path.clone());
    let mut probe_environment = super::environment(&helper, &private)?;
    probe_environment.remove("NODE_OPTIONS");
    probe_environment.remove("NODE_PATH");
    let argv = process::launcher_argv(&backend::argv(&helper, &private)?)?;
    let help = run_probe(
        &argv,
        &probe_environment,
        Path::new(&plan.cwd),
        &private.path,
        signals,
        timeout.min(PROBE_SECONDS),
    )
    .ok_or_else(|| {
        Failure::new(
            "node_restricted_capabilities_unavailable",
            "Node runtime capability discovery did not finish.",
        )
    })?;
    if offers_wasm_trap_option(&help) {
        set_wasm_trap_option(environment);
    }
    Ok(())
}

fn set_wasm_trap_option(environment: &mut BTreeMap<String, String>) {
    environment.insert(
        "NODE_OPTIONS".to_owned(),
        String::from_utf8_lossy(WASM_TRAP_OPTION).into_owned(),
    );
}

/// Put back the `NODE_OPTIONS` the command wrote in front of the runner,
/// behind whatever Guard itself settled. `settle` is the one caller, and it
/// calls this on its way out whichever backend it settled, so a route added
/// later cannot reach the runner without it.
///
/// The review reads such a prefix as inert and projects it away before it
/// classifies the command, so the sink receives a run that was authorized
/// with the value in place. Dropping it here would run a different job than
/// the one that was reviewed: a suite that needs `--experimental-vm-modules`
/// fails, and one sized with `--max-old-space-size` runs on the default
/// heap. The value is re-screened rather than trusted, by the same closed
/// screen the review used, and only an exact `NODE_OPTIONS` counts, because
/// only that spelling is the variable Node reads.
fn carry_written_options(plan: &ReadonlyPlan, environment: &mut BTreeMap<String, String>) {
    let Some(written) = plan
        .settings
        .iter()
        .rev()
        .find(|(name, _)| name == "NODE_OPTIONS")
        .map(|(_, value)| value.as_str())
        .filter(|value| guard_contracts::node_options_inert(value))
    else {
        return;
    };
    let settled = environment.remove("NODE_OPTIONS").unwrap_or_default();
    let options = [settled.trim(), written]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    environment.insert("NODE_OPTIONS".to_owned(), options);
}

/// What the help probe `argv` printed, when it exits cleanly in time. The
/// launcher starts it in a session of its own, which is tracked like the run
/// itself: an interrupt reaches its whole group, and the group is killed
/// when the time runs out and once the probe exits.
fn run_probe(
    argv: &[String],
    environment: &BTreeMap<String, String>,
    cwd: &Path,
    scratch: &Path,
    signals: &process::Signals,
    seconds: u64,
) -> Option<Vec<u8>> {
    let (program, arguments) = argv.split_first()?;
    let stdout = process::capture_file(scratch, "node-help").ok()?;
    let mut command = Command::new(program);
    command
        .args(arguments)
        .env_clear()
        .envs(environment)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(stdout.try_clone().ok()?)
        .stderr(Stdio::null());
    let (status, timed_out) = process::run_tracked(&mut command, signals, seconds, true).ok()?;
    (!timed_out && status.map(process::exit_code) == Some(0)).then(|| process::read_all(stdout))
}

/// Whether `plan` starts a transform image, as a Vitest run and a build do.
fn transform(plan: &ReadonlyPlan) -> bool {
    matches!(
        plan.profile_version.as_str(),
        VITEST_PROFILE | NODE_BUILD_PROFILE
    )
}

/// Whether the resident allows the help outright or, for a run that starts
/// a transform image, reads it as a capability of a read-only Vitest run.
fn allowed(response: &Map<String, Value>, transform: bool) -> bool {
    response.get("observe_mode") != Some(&Value::Bool(true))
        && (super::super::split::proven(response)
            || (transform && readonly_route(response) == Some(VITEST_ROUTE)))
}

/// Whether Node's help lists the option on a line of its own options: an
/// indented line that starts with it.
fn offers_wasm_trap_option(help: &[u8]) -> bool {
    help.split(|byte| *byte == b'\n').any(|line| {
        let indent = line
            .iter()
            .take_while(|byte| matches!(byte, b' ' | b'\t'))
            .count();
        indent > 0
            && line[indent..]
                .strip_prefix(WASM_TRAP_OPTION)
                .is_some_and(|rest| matches!(rest.first(), None | Some(b' ' | b'\t')))
    })
}

#[cfg(test)]
#[path = "contained_readonly_node_tests.rs"]
mod tests;
