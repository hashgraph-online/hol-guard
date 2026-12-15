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
