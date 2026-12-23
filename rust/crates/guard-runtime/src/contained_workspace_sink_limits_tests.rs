use super::*;

#[test]
fn limits_only_ever_come_down() {
    let infinite = libc::RLIM_INFINITY;
    assert_eq!(lowered(infinite, infinite, 256), (256, 256));
    assert_eq!(lowered(100, infinite, 256), (100, 256));
    assert_eq!(lowered(infinite, 200, 256), (200, 200));
    assert_eq!(lowered(1024, 4096, 256), (256, 256));
    assert_eq!(lowered(2048, 8192, 4096), (2048, 4096));
    assert_eq!(lowered(1024, 2048, 4096), (1024, 2048));
}

#[test]
fn required_limits_are_set_and_read_back_without_raising_inherited_limits() {
    for (initial, expected) in [
        ((libc::RLIM_INFINITY, libc::RLIM_INFINITY), (4096, 4096)),
        ((2048, 8192), (2048, 4096)),
        ((1024, 2048), (1024, 2048)),
    ] {
        let state = std::cell::Cell::new(initial);
        assert!(enforce_with(
            4096,
            || Ok(state.get()),
            |soft, hard| {
                state.set((soft, hard));
                Ok(())
            },
        ));
        assert_eq!(state.get(), expected);
    }
}

#[test]
fn required_limits_fail_closed_when_missing_rejected_or_unenforced() {
    use nix::errno::Errno;
    assert!(!enforce_with(
        4096,
        || Err(Errno::EINVAL),
        |_, _| panic!("must not set a missing resource"),
    ));
    assert!(!enforce_with(
        4096,
        || Ok((2048, 2048)),
        |_, _| Err(Errno::EPERM),
    ));
    assert!(!enforce_with(
        4096,
        || Ok((libc::RLIM_INFINITY, libc::RLIM_INFINITY)),
        |_, _| Ok(()),
    ));
    let calls = std::cell::Cell::new(0);
    assert!(!enforce_with(
        4096,
        || {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                Ok((8192, 8192))
            } else {
                Err(Errno::EINVAL)
            }
        },
        |_, _| Ok(()),
    ));
}

#[test]
fn writable_memory_leaves_room_for_the_isolates_of_a_worker_pool() {
    let gib = 1024 * 1024 * 1024;
    // Each isolate maps half a gigabyte of code range beside the heap.
    for processors in [8, 16, 64, 128] {
        assert!(writable_bytes(processors) >= ADDRESS_SPACE_BYTES + processors * gib / 2);
    }
    assert_eq!(writable_bytes(1), writable_bytes(8));
    assert_eq!(writable_bytes(4096), writable_bytes(128));
    assert!(writable_bytes(4096) < 80 * gib);
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    const CHILD: &str = "HOL_GUARD_TEST_LIMITS_CHILD";

    /// Runs its body only in the process the next test starts: a limit that
    /// came down cannot go up again.
    #[test]
    fn child() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        assert!(apply(4096, false));
        let limit = |resource| nix::sys::resource::getrlimit(resource).unwrap();
        let (soft, hard) = limit(Resource::RLIMIT_DATA);
        assert!(soft == hard && hard <= writable_bytes(128), "{soft} {hard}");
        // A WebAssembly memory reserves more than the whole earlier limit.
        assert_eq!(limit(Resource::RLIMIT_AS), (RESERVED_BYTES, RESERVED_BYTES));
        assert!(Vec::<u8>::new()
            .try_reserve_exact(hard as usize + 1)
            .is_err());
        println!("bounded");
    }

    #[test]
    fn a_run_is_bounded_by_the_memory_it_writes() {
        let (_, name) = module_path!().split_once("::").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([&format!("{name}::child"), "--exact", "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let printed = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && printed.contains("bounded"),
            "{printed}{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
