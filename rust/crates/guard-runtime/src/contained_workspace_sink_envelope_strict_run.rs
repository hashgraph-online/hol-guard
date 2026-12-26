//! The host side of a strict session: start the workspace's VM, hand the
//! session over to the envelope inside it, and stop the VM afterwards.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;
use std::time::Duration;

use nix::fcntl::{Flock, FlockArg};
use serde_json::{json, Map, Value};

use super::super::super::{egress, path_text, unavailable, Arguments, Outcome};
use super::super::conformance;
use super::super::signals::{forward_stop, take_stop_signals};
use super::super::{environment, Options};
use super::{
    config, instance_state, plan, private_dir, private_file, record_path, refused, Plan,
    LAUNCH_FILE, LIMACTL, MAX_SOCKET_PATH, RESULT_FILE, RUNTIME_NAME, VM_RUNTIME,
};

/// The host variables the harness keeps; the VM supplies the rest.
const PASSED: [&str; 4] = ["LANG", "LC_ALL", "TERM", "COLORTERM"];
const POLL: Duration = Duration::from_millis(200);
/// How long a stopped VM manager command has to undo what it started.
const STOP_GRACE: Duration = Duration::from_secs(10);

pub(in super::super) fn run(options: &Options) -> Outcome<i32> {
    let start = |_| refused("The strict session could not start; nothing was started.");
    let workspace = std::env::current_dir()
        .and_then(std::fs::canonicalize)
        .map_err(start)?;
    let guard_home = std::fs::canonicalize(&options.guard_home).map_err(start)?;
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .and_then(|home| home.canonicalize().ok())
        .ok_or_else(|| unavailable("home"))?;
    let plan = plan(options, &workspace, &home, &guard_home)?;
    if plan.sessions.join("broker.sock").as_os_str().len() > MAX_SOCKET_PATH {
        return Err(unavailable("session_directory"));
    }
    let limactl = LIMACTL
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
        .ok_or_else(|| {
            refused(
                "The strict provider needs Lima (limactl) installed from Homebrew. Nothing was \
                 started.",
            )
        })?;
    private_dir(&plan.sessions)?;
    private_dir(&plan.lima_home)?;
    // One session per workspace at a time: they share the VM.
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(plan.sessions.join("lock"))
        .map_err(start)?;
    let _lock = Flock::lock(lock, FlockArg::LockExclusiveNonblock).map_err(|_| {
        refused("Another strict session runs for this workspace. Nothing was started.")
    })?;
    let stop = take_stop_signals()?;
    prepare_vm(&limactl, &plan, &stop)?;
    // From here on, every return stops the VM, a failed start included: the
    // VM manager can leave its host agent running when the guest never
    // becomes ready.
    let _running = Running {
        limactl: &limactl,
        plan: &plan,
    };
    let started = run_until_stopped(
        lima(&limactl, &plan).args(["start", "--tty=false", plan.name.as_str()]),
        &stop,
    );
    if !started {
        return Err(refused("The strict VM did not start. Nothing was started."));
    }
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| unavailable("session_id"))?;
    let id = hex::encode(id);
    let share = plan.sessions.join(&id);
    private_dir(&share.join("trust"))?;
    let arguments = Arguments {
        harness: options.harness.clone(),
        guard_home: guard_home.clone(),
        workspace: workspace.clone(),
        request_file: PathBuf::new(),
        request_sha256: String::new(),
        home: home.clone(),
    };
    let mut payload = Map::new();
    payload.insert("session_id".into(), Value::String(id));
    let egress = egress::open(&arguments, &payload, &path_text(&workspace)?);
    let socket = plan.sessions.join("broker.sock");
    let _ = std::fs::remove_file(&socket);
    let egress = egress
        .filter(|egress| crate::contained_egress_forward::serve_host(&socket, egress.port).is_ok());
    let trust = share.join("trust");
    // The names the caller declared go in beside the fixed ones.
    let passed: Vec<&str> = PASSED
        .iter()
        .copied()
        .chain(options.pass_env.iter().map(String::as_str))
        .collect();
    let launch = json!({
        "environment": environment(&passed, egress.as_ref(), &trust)?,
        "broker_port": egress.as_ref().map(|egress| egress.port),
        "hidden": conformance::hidden_paths(&home, &guard_home, &[workspace.as_path(), plan.sessions.as_path(), plan.runtime.as_path()]),
    });
    private_file(&share.join(LAUNCH_FILE), launch.to_string().as_bytes())?;
    let code = in_vm(&limactl, &plan, &share, options, &stop);
    let check_passed = options.check && code.as_ref().is_ok_and(|status| *status == 0);
    let result = std::fs::read(share.join(RESULT_FILE))
        .ok()
        .map_or(ResultDisposition::Unknown, |bytes| {
            result_disposition(&bytes, check_passed, options.check)
        });
    if result != ResultDisposition::Dispose {
        eprintln!(
            "hol-guard sandbox: changes from the strict session were not applied to the \
             workspace; the VM's session directory keeps them."
        );
    } else {
        let _ = std::fs::remove_dir_all(&share);
    }
    if code.as_ref().is_ok_and(|status| *status == 0) && result == ResultDisposition::Unknown {
        return Err(refused("The command ran, but Guard could not verify the strict session's final workspace settlement. The session is retained."));
    }
    code
}

/// A started VM, stopped when the session ends however it ends.
struct Running<'a> {
    limactl: &'a Path,
    plan: &'a Plan,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        let _ = lima(self.limactl, self.plan)
            .args(["stop", self.plan.name.as_str()])
            .status();
    }
}

fn lima(limactl: &Path, plan: &Plan) -> Command {
    let mut command = Command::new(limactl);
    command
        .env_clear()
        .env("LIMA_HOME", &plan.lima_home)
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .envs(std::env::var_os("HOME").map(|home| ("HOME", home)));
    command
}

/// Run a VM manager command to its end; whether it succeeded. A stop signal
/// received meanwhile ends the command and counts as a failure. The command
/// is asked to stop first, so it can undo what it started, and is killed
/// only when it does not end in time.
fn run_until_stopped(command: &mut Command, stop: &super::super::signals::StopSignals) -> bool {
    let Ok(mut child) = command.spawn() else {
        return false;
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if stop.received.load(Ordering::SeqCst) == 0 => std::thread::sleep(POLL),
            _ => {
                if let Ok(pid) = i32::try_from(child.id()) {
                    let _ = nix::sys::signal::kill(
                        nix::unistd::Pid::from_raw(pid),
                        nix::sys::signal::Signal::SIGTERM,
                    );
                }
                let deadline = std::time::Instant::now() + STOP_GRACE;
                while std::time::Instant::now() < deadline && matches!(child.try_wait(), Ok(None)) {
                    std::thread::sleep(POLL);
                }
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

/// Create the instance from Guard's configuration, or check the one that
/// exists against it.
fn prepare_vm(
    limactl: &Path,
    plan: &Plan,
    stop: &super::super::signals::StopSignals,
) -> Outcome<()> {
    let failed = || refused("The strict VM did not start. Nothing was started.");
    // A Lima default or override file would change every instance.
    let shared = plan.lima_home.join("_config");
    if ["default.yaml", "override.yaml"]
        .iter()
        .any(|name| shared.join(name).exists())
    {
        return Err(refused(
            "The strict VM's Lima home has a default or override configuration. Nothing was \
             started.",
        ));
    }
    let config = config(plan)?;
    match instance_state(plan, &config) {
        Some(true) => {}
        Some(false) => {
            let file = plan.sessions.join("lima.yaml");
            let _ = std::fs::remove_file(&file);
            private_file(&file, config.as_bytes())?;
            let created = run_until_stopped(
                lima(limactl, plan)
                    .args(["create", "--tty=false", "--name", plan.name.as_str()])
                    .arg(&file),
                stop,
            );
            let _ = std::fs::remove_file(record_path(plan));
            // No instance existed before this attempt, so one a failed or
            // stopped create left behind is this attempt's own, and is
            // removed so the next launch can create it again.
            if !created {
                let _ = lima(limactl, plan)
                    .args(["delete", "--force", plan.name.as_str()])
                    .status();
                return Err(failed());
            }
            if private_file(&record_path(plan), config.as_bytes()).is_err() {
                return Err(failed());
            }
        }
        None => {
            return Err(refused(
                "The strict VM for this workspace was changed outside Guard. Nothing was \
                 started.",
            ))
        }
    }
    Ok(())
}

/// Run the envelope as VM root through the VM manager's shell, passing stop
/// signals on; its exit code.
fn in_vm(
    limactl: &Path,
    plan: &Plan,
    share: &Path,
    options: &Options,
    stop: &super::super::signals::StopSignals,
) -> Outcome<i32> {
    let start = |_| refused("The strict session could not start; nothing was started.");
    let ids = format!(
        "{}:{}",
        nix::unistd::getuid().as_raw(),
        nix::unistd::getgid().as_raw()
    );
    let mut command = lima(limactl, plan);
    command
        .env("TERM", std::env::var_os("TERM").unwrap_or_default())
        .args(["shell", "--workdir"])
        .arg(&plan.workspace)
        .args([plan.name.as_str(), "sudo", "-n"])
        .arg(format!("{VM_RUNTIME}/{RUNTIME_NAME}"))
        .args(["sandbox", super::super::VERB, "--in-vm"])
        .arg(share)
        .args([
            "--host-ids",
            ids.as_str(),
            "--harness",
            options.harness.as_str(),
        ]);
    if options.check {
        command.arg("--check");
    } else {
        command.arg("--").args(&options.command);
    }
    let mut child = command.spawn().map_err(start)?;
    stop.child
        .store(i32::try_from(child.id()).unwrap_or(0), Ordering::SeqCst);
    let status = loop {
        if let Some(status) = child.try_wait().map_err(start)? {
            stop.child.store(0, Ordering::SeqCst);
            break status;
        }
        forward_stop(&stop.received, child.id());
        std::thread::sleep(POLL);
    };
    use std::os::unix::process::ExitStatusExt;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
}

/// A truthful final result separates known held work from an unknown outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResultDisposition {
    Dispose,
    Keep,
    Unknown,
}

fn result_disposition(bytes: &[u8], check_passed: bool, checking: bool) -> ResultDisposition {
    use ResultDisposition::*;
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ResultReceipt {
        waiting: Option<u64>,
        #[serde(default)]
        probe_disposable: bool,
    }
    let Ok(receipt) = serde_json::from_slice::<ResultReceipt>(bytes) else {
        return Unknown;
    };
    let Some(waiting) = receipt.waiting else {
        return Unknown;
    };
    if checking {
        // Synthetic-probe disposal is not a claim its held changes applied.
        if check_passed && receipt.probe_disposable && waiting > 0 {
            Dispose
        } else {
            Unknown
        }
    } else if receipt.probe_disposable {
        Unknown
    } else if waiting == 0 {
        Dispose
    } else {
        Keep
    }
}

#[cfg(test)]
mod settlement_tests {
    use super::{result_disposition, ResultDisposition::*};

    #[test]
    fn only_a_confirmed_probe_can_dispose_its_intentional_held_artifacts() {
        let probe = br#"{"waiting":1,"probe_disposable":true}"#;
        assert_eq!(result_disposition(probe, true, true), Dispose);
        assert_eq!(result_disposition(probe, false, true), Unknown);
        assert_eq!(result_disposition(probe, false, false), Unknown);
        assert_eq!(result_disposition(br#"{"waiting":0}"#, true, true), Unknown);
        assert_eq!(
            result_disposition(br#"{"waiting":null,"probe_disposable":true}"#, true, true),
            Unknown
        );
        assert_eq!(
            result_disposition(br#"{"waiting":0,"probe_disposable":true}"#, true, true),
            Unknown
        );
        assert_eq!(
            result_disposition(br#"{"waiting":0}"#, false, false),
            Dispose
        );
        assert_eq!(result_disposition(br#"{"waiting":2}"#, false, false), Keep);
        assert_eq!(
            result_disposition(br#"{"waiting":null}"#, false, false),
            Unknown
        );
        assert_eq!(result_disposition(br#"{}"#, false, false), Unknown);
        assert_eq!(
            result_disposition(br#"{"waiting":0,"unexpected":1}"#, false, false),
            Unknown
        );
    }
}
