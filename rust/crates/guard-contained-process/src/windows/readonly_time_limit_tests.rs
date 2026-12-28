//! A program's time limit counts from its own start, not from the moment its
//! private copy begins.

use super::tests::workspace;
use super::*;

/// The copy here takes longer than the limit, as it does for `timeout 2` on a
/// busy machine. The program itself answers at once and must not be stopped.
#[test]
fn time_limit_starts_with_the_program() {
    let (_directory, workspace) = workspace();
    let executable =
        PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\hostname.exe");
    let environment: Vec<(OsString, OsString)> = ["SystemRoot", "PATH", "PATHEXT"]
        .iter()
        .filter_map(|name| std::env::var_os(name).map(|value| ((*name).into(), value)))
        .collect();
    let time_limit = Duration::from_secs(5);
    let slept = AtomicBool::new(false);
    let slow_copy = |_: &Path| {
        if !slept.swap(true, std::sync::atomic::Ordering::Relaxed) {
            std::thread::sleep(time_limit + Duration::from_secs(1));
        }
        false
    };
    let output = run_readonly_snapshot(ReadonlySnapshotRun {
        workspace: &workspace,
        cwd: &workspace,
        executable: &executable,
        arguments: &[],
        environment: &environment,
        withhold: &slow_copy,
        max_entries: 100,
        max_bytes: 1024 * 1024,
        output_cap: 64 * 1024,
        time_limit,
        cancel: &AtomicBool::new(false),
        job_limits: guard_runtime_windows_process::ResourceLimits {
            active_processes: Some(8),
            ..Default::default()
        },
        build: None,
        stage_executable: false,
        staged_environment: None,
        python: None,
        git_metadata: None,
        winsock: false,
        node_preload: None,
        errors_to_output: false,
    })
    .unwrap();
    assert!(slept.into_inner());
    assert!(!output.timed_out, "{output:?}");
}
