use super::*;
use std::env;
use std::io::Write;

const SENTINEL_ENV: &str = "HOL_GUARD_TEST_UNLISTED_HANDLE";

#[test]
fn short_win32_path_keeps_8_3_form() {
    let encoded = wide_path(Path::new(r"C:\Users\runneradmin\native-runtime")).unwrap();
    assert!(!encoded.starts_with(&[92, 92, 63, 92]));
}

#[test]
fn over_max_path_drive_path_uses_verbatim_prefix() {
    let long = format!(r"C:\Users\runneradmin\{}", "long-private-home-".repeat(14));
    assert!(long.encode_utf16().count() >= MAX_PATH);
    let encoded = wide_path(Path::new(&long)).unwrap();
    let prefix: Vec<u16> = r"\\?\".encode_utf16().collect();
    assert!(encoded.starts_with(&prefix));
    assert!(!encoded[prefix.len()..].starts_with(&prefix));
    assert_eq!(encoded.last().copied(), Some(0));
}

#[test]
fn over_max_path_unc_uses_unc_verbatim_prefix() {
    let long = format!(r"\\server\share\{}", "long-private-home-".repeat(14));
    assert!(long.encode_utf16().count() >= MAX_PATH);
    let encoded = wide_path(Path::new(&long)).unwrap();
    let prefix: Vec<u16> = r"\\?\UNC\".encode_utf16().collect();
    assert!(encoded.starts_with(&prefix));
    let tail: Vec<u16> = format!(r"server\share\{}", "long-private-home-".repeat(14))
        .encode_utf16()
        .chain([0])
        .collect();
    assert_eq!(&encoded[prefix.len()..], tail.as_slice());
}

#[test]
fn over_max_path_forward_slashes_are_normalized() {
    let long = format!("C:/Users/runneradmin/{}", "long-private-home-".repeat(14));
    assert!(long.encode_utf16().count() >= MAX_PATH);
    let encoded = wide_path(Path::new(&long)).unwrap();
    let prefix: Vec<u16> = r"\\?\".encode_utf16().collect();
    let expected: Vec<u16> = format!(r"C:\Users\runneradmin\{}", "long-private-home-".repeat(14))
        .encode_utf16()
        .chain([0])
        .collect();
    assert_eq!(&encoded[..prefix.len()], prefix.as_slice());
    assert_eq!(&encoded[prefix.len()..], expected.as_slice());
}

#[test]
fn already_verbatim_long_path_is_not_reprefixed() {
    let long = format!(
        r"\\?\C:\Users\runneradmin\{}",
        "long-private-home-".repeat(12)
    );
    let encoded = wide_path(Path::new(&long)).unwrap();
    let expected: Vec<u16> = long.encode_utf16().chain([0]).collect();
    assert_eq!(encoded, expected);
}

#[test]
fn long_device_path_is_not_rewritten() {
    let long = format!(
        r"\\.\C:\Users\runneradmin\{}",
        "long-private-home-".repeat(12)
    );
    let encoded = wide_path(Path::new(&long)).unwrap();
    let expected: Vec<u16> = long.encode_utf16().chain([0]).collect();
    assert_eq!(encoded, expected);
}

#[test]
fn long_relative_path_is_not_verbatim() {
    let long = "long-private-home-".repeat(20);
    assert!(long.encode_utf16().count() >= MAX_PATH);
    let encoded = wide_path(Path::new(&long)).unwrap();
    assert!(!encoded.starts_with(&[92, 92, 63, 92]));
}

#[test]
fn inherited_handle_is_not_leaked() {
    if let Ok(raw_handle) = env::var(SENTINEL_ENV) {
        let handle = raw_handle.parse::<usize>().expect("test handle is numeric") as HANDLE;
        let mut flags = 0;
        let inherited = unsafe {
            GetHandleInformation(handle, &mut flags) != FALSE
                && GetFileType(handle) == FILE_TYPE_UNKNOWN
        };
        assert!(!inherited, "unlisted parent handle reached managed child");
        return;
    }

    let mut security = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as DWORD,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: TRUE,
    };
    let mut open_handles = Vec::new();
    for _ in 0..128 {
        open_handles.push(create_null_handle(GENERIC_WRITE, &mut security).unwrap());
    }
    let sentinel = unsafe { CreateEventW(&mut security, FALSE, FALSE, null()) };
    assert!(!sentinel.is_null());
    let sentinel = unsafe { OwnedHandle::from_raw_handle(sentinel as RawHandle) };
    env::set_var(
        SENTINEL_ENV,
        (sentinel.as_raw_handle() as usize).to_string(),
    );

    let executable = env::current_exe().unwrap();
    let arguments = [
        OsStr::new("--nocapture"),
        OsStr::new("inherited_handle_is_not_leaked"),
    ];
    let mut child = spawn_managed_child(&executable, &arguments).unwrap();
    let mut stdin = child.take_stdin().unwrap();
    stdin.flush().unwrap();
    drop(stdin);
    assert!(child
        .wait_success_with_timeout(std::time::Duration::from_secs(2))
        .unwrap());
    env::remove_var(SENTINEL_ENV);
    drop(open_handles);
}

const SUSPENDED_PROBE_ENV: &str = "HOL_GUARD_TEST_SUSPENDED_CHILD_PID_FILE";

/// Probe body: create a managed child suspended, publish its process ID, then
/// wait to be terminated before resuming it.
#[test]
fn suspended_child_probe() {
    let Ok(pid_file) = env::var(SUSPENDED_PROBE_ENV) else {
        return;
    };
    let executable = env::current_exe().unwrap();
    let suspended = create_suspended_managed_child(&executable, &[OsStr::new("--list")]).unwrap();
    std::fs::write(format!("{pid_file}.tmp"), suspended.id().to_string()).unwrap();
    std::fs::rename(format!("{pid_file}.tmp"), &pid_file).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(60));
    std::mem::forget(suspended);
}

/// A parent terminated between creating the managed child and resuming it
/// (a hook timeout or case cleanup killing it mid-spawn) must not leave the
/// child suspended forever. Such a child never runs, so it never sees its
/// closed stdin and never exits.
#[test]
fn child_dies_with_parent_killed_before_resume() {
    if env::var(SUSPENDED_PROBE_ENV).is_ok() {
        return;
    }
    let directory = env::temp_dir().join(format!(
        "guard-suspended-child-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let pid_file = directory.join("child.pid");
    let mut parent = std::process::Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "windows::tests::suspended_child_probe",
            "--nocapture",
        ])
        .env(SUSPENDED_PROBE_ENV, &pid_file)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let child_pid = loop {
        if let Ok(text) = std::fs::read_to_string(&pid_file) {
            break text.trim().parse::<u32>().unwrap();
        }
        if std::time::Instant::now() >= deadline {
            let _ = parent.kill();
            let _ = parent.wait();
            let _ = std::fs::remove_dir_all(&directory);
            panic!("probe never published its suspended child");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    // Hard termination: no destructor in the parent runs.
    parent.kill().unwrap();
    parent.wait().unwrap();
    let exited =
        process_lifecycle::wait_for_process_exit(child_pid, std::time::Duration::from_secs(10))
            .unwrap();
    if !exited {
        let _ = terminate_process(child_pid);
    }
    let _ = std::fs::remove_dir_all(&directory);
    assert!(exited, "suspended managed child outlived its killed parent");
}

mod contained_file {
    use super::*;
    use std::ffi::OsString;
    use std::fs::File;
    use std::io::Read;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};
    use winapi::um::jobapi::IsProcessInJob;

    const PROBE: &str = "windows::tests::contained_file::probe";
    const MODE: &str = "GUARD_CONTAINED_TEST_MODE";
    const CWD: &str = "GUARD_CONTAINED_TEST_CWD";
    const RAW_OUT: &[u8] = b"fixture-out\0\xff\r\n";
    const RAW_ERR: &[u8] = b"fixture-err\0\xfe\r\n";

    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let path = env::temp_dir().join(format!(
                "guard-contained-fixture-{}-{}",
                std::process::id(),
                crate::unique_nanos::unique_nanos()
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn environment(mode: &str, cwd: &Path) -> Vec<(OsString, OsString)> {
        vec![
            (MODE.into(), mode.into()),
            (CWD.into(), cwd.as_os_str().into()),
            ("SystemRoot".into(), env::var_os("SystemRoot").unwrap()),
            ("GUARD_CONTAINED_VALUE".into(), "fixture-雪".into()),
            ("GUARD_CONTAINED_EMPTY".into(), "".into()),
        ]
    }

    fn launch(mode: &str, cwd: &Path, out: &File, err: &File, suspended: bool) -> ChildJobGuard {
        let executable = env::current_exe().unwrap();
        let args = ["--exact", PROBE, "--ignored", "--nocapture", "--quiet"].map(OsStr::new);
        let environment = environment(mode, cwd);
        let command = CaptureCommand {
            executable: &executable,
            args: &args,
            cwd,
            environment: &environment,
        };
        if suspended {
            child_tree::create_suspended_contained_file_child(command, out, err)
        } else {
            spawn_contained_file_child(command, out, err)
        }
        .unwrap()
    }

    fn assert_member(process: HANDLE, job: HANDLE) {
        let mut member = FALSE;
        // SAFETY: Callers keep the process and job owners live throughout the query.
        assert_ne!(unsafe { IsProcessInJob(process, job, &mut member) }, FALSE);
        assert_ne!(member, FALSE, "child must already belong to the launch job");
    }

    fn publish_pid(cwd: &Path, name: &str, pid: u32) {
        let temporary = cwd.join(format!("{name}.tmp"));
        std::fs::write(&temporary, pid.to_string()).unwrap();
        std::fs::rename(temporary, cwd.join(name)).unwrap();
    }

    fn read_pid(path: &Path) -> io::Result<u32> {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Ok(text) = std::fs::read_to_string(path) {
                return text
                    .parse()
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "fixture did not publish PID",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn assert_exited(pid: u32) {
        let exited = wait_for_process_exit(pid, Duration::from_secs(10)).unwrap();
        if !exited {
            let _ = terminate_process(pid);
        }
        assert!(exited, "contained fixture outlived its job owner");
    }

    #[test]
    #[ignore = "subprocess fixture for contained file launches"]
    fn probe() {
        let mode = env::var(MODE).unwrap();
        let cwd = PathBuf::from(env::var_os(CWD).unwrap());
        match mode.as_str() {
            "raw" | "raw-high" => {
                assert_eq!(
                    std::fs::canonicalize(env::current_dir().unwrap()).unwrap(),
                    std::fs::canonicalize(&cwd).unwrap()
                );
                assert_eq!(env::var("GUARD_CONTAINED_VALUE").unwrap(), "fixture-雪");
                assert_eq!(env::var("GUARD_CONTAINED_EMPTY").unwrap(), "");
                assert!(env::var_os("PATH").is_none(), "parent environment leaked");
                assert_eq!(io::stdin().read(&mut [0]).unwrap(), 0);
                io::stdout().write_all(RAW_OUT).unwrap();
                io::stdout().flush().unwrap();
                io::stderr().write_all(RAW_ERR).unwrap();
                io::stderr().flush().unwrap();
                std::process::exit(if mode == "raw" {
                    259
                } else {
                    0xc000_0005_u32 as i32
                });
            }
            "tree" | "orphan" => {
                let child = std::process::Command::new(env::current_exe().unwrap())
                    .args(["--exact", PROBE, "--ignored", "--nocapture"])
                    .env(MODE, "hold")
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .unwrap();
                publish_pid(&cwd, "descendant.pid", child.id());
                // The job owner must clean up this intentionally unreaped descendant.
                if mode == "tree" {
                    std::thread::sleep(Duration::from_secs(60));
                }
                std::process::exit(0);
            }
            "nested" | "suspended" => {
                let out = File::create(cwd.join("inner.out")).unwrap();
                let err = File::create(cwd.join("inner.err")).unwrap();
                let suspended = mode == "suspended";
                let child = launch(
                    if suspended { "hold" } else { "tree" },
                    &cwd,
                    &out,
                    &err,
                    suspended,
                );
                assert_member(
                    child.process.as_raw_handle() as HANDLE,
                    child.job.as_ref().unwrap().as_raw_handle() as HANDLE,
                );
                if suspended {
                    assert_eq!(child.try_wait().unwrap(), None);
                }
                publish_pid(&cwd, "inner.pid", child.id());
                std::thread::sleep(Duration::from_secs(60));
                drop(child);
            }
            "hold" => std::thread::sleep(Duration::from_secs(60)),
            _ => panic!("unknown contained fixture mode"),
        }
    }

    #[test]
    fn explicit_environment_cwd_raw_files_and_unsigned_exit_status() {
        let directory = Directory::new();
        for (mode, code) in [("raw", 259), ("raw-high", 0xc000_0005_u32)] {
            for merge in [false, true] {
                let out = File::create(directory.0.join("stdout.bin")).unwrap();
                let err = File::create(directory.0.join("stderr.bin")).unwrap();
                let child = launch(
                    mode,
                    &directory.0,
                    &out,
                    if merge { &out } else { &err },
                    false,
                );
                assert_exited(child.id());
                assert_eq!(child.try_wait().unwrap(), Some(code));
                assert_eq!(child.try_wait().unwrap(), Some(code));
                let expected = if merge {
                    [RAW_OUT, RAW_ERR].concat()
                } else {
                    RAW_OUT.to_vec()
                };
                // libtest writes its header before entering the raw-output fixture.
                assert!(std::fs::read(directory.0.join("stdout.bin"))
                    .unwrap()
                    .ends_with(&expected));
                assert_eq!(
                    std::fs::read(directory.0.join("stderr.bin")).unwrap(),
                    if merge { &[][..] } else { RAW_ERR }
                );
                for file in [&out, &err] {
                    let mut flags = 0;
                    assert_ne!(
                        unsafe { GetHandleInformation(file.as_raw_handle() as HANDLE, &mut flags) },
                        FALSE
                    );
                    assert_eq!(flags & HANDLE_FLAG_INHERIT, 0);
                }
            }
        }
    }

    #[test]
    fn restricted_output_launch_skips_an_elapsed_deadline() {
        let directory = Directory::new();
        let (_read, write) = io::pipe().unwrap();
        let absent = directory.0.join("absent-fixture.exe");
        let command = CaptureCommand {
            executable: &absent,
            args: &[],
            cwd: &directory.0,
            environment: &[],
        };
        assert!(
            spawn_contained_output_child(command, &write, &write, Instant::now())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn restricted_output_launch_preserves_merged_pipe_order() {
        let directory = Directory::new();
        let (mut read, out) = io::pipe().unwrap();
        let err = out.try_clone().unwrap();
        let executable = env::current_exe().unwrap();
        let args = ["--exact", PROBE, "--ignored", "--nocapture", "--quiet"].map(OsStr::new);
        let environment = environment("raw", &directory.0);
        let command = CaptureCommand {
            executable: &executable,
            args: &args,
            cwd: &directory.0,
            environment: &environment,
        };
        let mut child = spawn_contained_output_child(
            command,
            &out,
            &err,
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap()
        .unwrap();
        drop((out, err));
        assert_exited(child.id());
        assert_eq!(child.try_wait().unwrap(), Some(259));
        child
            .terminate_and_wait(Instant::now() + Duration::from_secs(2))
            .unwrap();
        let mut captured = Vec::new();
        read.read_to_end(&mut captured).unwrap();
        assert!(captured.ends_with(&[RAW_OUT, RAW_ERR].concat()));
    }

    #[test]
    fn drop_kills_tree_including_an_ordinary_nested_job() {
        let directory = Directory::new();
        let out = File::create(directory.0.join("stdout.bin")).unwrap();
        let err = File::create(directory.0.join("stderr.bin")).unwrap();
        let child = launch("nested", &directory.0, &out, &err, false);
        let inner = read_pid(&directory.0.join("inner.pid")).unwrap();
        let descendant = read_pid(&directory.0.join("descendant.pid")).unwrap();
        for pid in [inner, descendant] {
            let process =
                open_process(pid, winapi::um::winnt::PROCESS_QUERY_LIMITED_INFORMATION).unwrap();
            assert_member(
                process.as_raw_handle() as HANDLE,
                child.job.as_ref().unwrap().as_raw_handle() as HANDLE,
            );
            assert_eq!(process_liveness(pid), Some(true));
        }
        let root = child.id();
        drop(child);
        for pid in [root, inner, descendant] {
            assert_exited(pid);
        }
    }

    #[test]
    fn explicit_cleanup_waits_for_every_job_member() {
        for mode in ["nested", "orphan"] {
            let directory = Directory::new();
            let out = File::create(directory.0.join("stdout.bin")).unwrap();
            let err = File::create(directory.0.join("stderr.bin")).unwrap();
            let mut child = launch(mode, &directory.0, &out, &err, false);
            let descendant = read_pid(&directory.0.join("descendant.pid")).unwrap();
            let mut pids = vec![child.id(), descendant];
            if mode == "nested" {
                pids.push(read_pid(&directory.0.join("inner.pid")).unwrap());
            } else {
                assert_exited(child.id());
                assert_eq!(process_liveness(descendant), Some(true));
            }
            let processes: Vec<_> = pids
                .into_iter()
                .map(|pid| open_process(pid, winapi::um::winnt::SYNCHRONIZE).unwrap())
                .collect();
            child
                .terminate_and_wait(Instant::now() + Duration::from_secs(10))
                .unwrap();
            for process in processes {
                assert_eq!(
                    unsafe { WaitForSingleObject(process.as_raw_handle() as HANDLE, 0) },
                    WAIT_OBJECT_0
                );
            }
        }
    }

    #[test]
    fn atomic_membership_kills_child_when_supervisor_dies_before_resume() {
        let directory = Directory::new();
        // Do not put this supervisor in a test-owned job: that could mask a
        // missing kill-on-close job on its still-suspended child.
        let mut supervisor = std::process::Command::new(env::current_exe().unwrap())
            .args(["--exact", PROBE, "--ignored", "--nocapture"])
            .env_clear()
            .envs(environment("suspended", &directory.0))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = read_pid(&directory.0.join("inner.pid"));
        // Hard termination deliberately skips all supervisor destructors.
        let killed = supervisor.kill();
        let reaped = supervisor.wait();
        let pid = pid.unwrap();
        killed.unwrap();
        reaped.unwrap();
        assert_exited(pid);
    }
}
