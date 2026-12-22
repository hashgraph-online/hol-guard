//! The program the sink starts to run a command under its backend: this
//! runtime itself.
use std::path::PathBuf;

#[cfg(test)]
thread_local! {
    static TEST_RUNTIME: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn path() -> std::io::Result<PathBuf> {
    #[cfg(test)]
    if let Some(runtime) = TEST_RUNTIME.with(|runtime| runtime.borrow().clone()) {
        return Ok(runtime);
    }
    std::env::current_exe()
}

/// In a unit test the running program is the test harness, which refuses the
/// backend's options. Use the runtime binary Cargo built beside it.
#[cfg(all(test, unix))]
pub(super) fn use_built_runtime() {
    let harness = std::env::current_exe().unwrap();
    let runtime = harness
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("hol-guard-runtime");
    assert!(
        runtime.is_file(),
        "build the runtime binary first: {}",
        runtime.display()
    );
    TEST_RUNTIME.with(|slot| *slot.borrow_mut() = Some(runtime));
}
