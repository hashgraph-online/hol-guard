//! Records which screen kept a review, for a local measurement build.
use std::cell::RefCell;
use std::io::Write;

thread_local! {
    static STEPS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
}

pub(crate) fn step(name: &'static str) -> bool {
    STEPS.with(|steps| steps.borrow_mut().push(name));
    false
}

pub(crate) fn clear() {
    STEPS.with(|steps| steps.borrow_mut().clear());
}

pub(crate) fn write(home: Option<&str>, stage: &str, before: &str, after: &str) {
    let Some(home) = home else { return };
    let last = STEPS.with(|steps| {
        let steps = steps.borrow();
        steps[steps.len().saturating_sub(10)..].join(" ")
    });
    let path = std::path::Path::new(home).join("screens.log");
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(file, "{stage} {before} {after} | {last}");
    }
}
