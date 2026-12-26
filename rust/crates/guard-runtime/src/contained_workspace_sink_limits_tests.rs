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

#[test]
fn a_node_run_keeps_the_usual_address_space_where_its_own_bounds_do_not_hold() {
    let bounds = |refused: &[(Resource, u64)]| {
        let mut held = Vec::new();
        let bounded = bound_node_memory(1, |resource, requested| {
            let holds = !refused
                .iter()
                .any(|(name, bytes)| *name as u32 == resource as u32 && *bytes == requested);
            if holds {
                held.push((resource as u32, requested));
            }
            holds
        });
        (bounded, held)
    };
    let data = (Resource::RLIMIT_DATA, 1);
    let wide = (Resource::RLIMIT_AS, RESERVED_BYTES);
    let usual = (Resource::RLIMIT_AS, ADDRESS_SPACE_BYTES);
    let named = |(resource, requested): (Resource, u64)| (resource as u32, requested);
    assert_eq!(bounds(&[]), (true, vec![named(data), named(wide)]));
    // The wide address space is never set without the bound on writable memory.
    assert_eq!(bounds(&[data]), (true, vec![named(usual)]));
    assert_eq!(bounds(&[wide]), (true, vec![named(data), named(usual)]));
    // A run that no bound holds for does not start.
    assert_eq!(bounds(&[data, usual]), (false, vec![]));
}

#[test]
fn only_a_run_that_may_start_node_gets_its_memory_bounds() {
    let argv = |text: &str| ["bash", "-c", text].map(str::to_owned).to_vec();
    let directory = tempfile::tempdir().unwrap();
    let plain = directory.path().join("plain");
    std::fs::create_dir_all(plain.join("src")).unwrap();
    for text in [
        "npx vitest run && git status --short",
        "npm test | tail -5",
        "cd web && ./node_modules/.bin/vitest run",
        "/usr/local/bin/node build.js; ls",
    ] {
        assert!(may_start_node(&plain, &argv(text)), "{text}");
    }
    for text in [
        "pytest -q | tail -3",
        "cargo test && git status",
        "python -c 'import node_tools'",
        "make test",
    ] {
        assert!(!may_start_node(&plain, &argv(text)), "{text}");
    }
    // A task file may start Node in a project that has one, at its root or in
    // a folder of its own.
    for folder in ["", "web"] {
        let project = directory.path().join(format!("project{folder}"));
        std::fs::create_dir_all(project.join(folder)).unwrap();
        std::fs::write(project.join(folder).join("package.json"), "{}").unwrap();
        assert!(may_start_node(&project, &argv("make test")), "{folder}");
    }
}

#[test]
fn the_launcher_is_told_which_bounds_a_backend_needs() {
    let directory = tempfile::tempdir().unwrap();
    let words = || vec![serde_json::json!("bwrap"), serde_json::json!("--")];
    let backend = |text: &str| backend(words(), directory.path(), &[text.to_owned()]);
    assert_eq!(backend("pytest").unwrap(), ["bwrap", "--"]);
    assert_eq!(
        backend("npm test").unwrap(),
        [super::super::NODE_MEMORY, "bwrap", "--"]
    );
    let number = vec![serde_json::json!("bwrap"), serde_json::json!(1)];
    assert!(super::backend(number, directory.path(), &[]).is_none());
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
        let limit = |resource| nix::sys::resource::getrlimit(resource).unwrap();
        // The process may have come with lower limits of its own; they stay.
        let expected = |resource, requested| {
            let (soft, hard) = limit(resource);
            lowered(soft, hard, requested)
        };
        let processors = std::thread::available_parallelism().unwrap().get() as u64;
        let data = expected(Resource::RLIMIT_DATA, writable_bytes(processors));
        // A WebAssembly memory reserves more than the whole earlier limit.
        let space = expected(Resource::RLIMIT_AS, RESERVED_BYTES);
        assert!(apply(4096, true));
        assert_eq!(limit(Resource::RLIMIT_DATA), data);
        assert_eq!(limit(Resource::RLIMIT_AS), space);
        assert!(Vec::<u8>::new()
            .try_reserve_exact(data.0 as usize + 1)
            .is_err());
        // Without Node the address space itself is bounded, shared maps too.
        let space = expected(Resource::RLIMIT_AS, ADDRESS_SPACE_BYTES);
        assert!(apply(4096, false));
        assert_eq!(limit(Resource::RLIMIT_AS), space);
        println!("bounded");
    }

    #[test]
    fn a_node_run_is_bounded_by_the_memory_it_writes() {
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
