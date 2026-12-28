//! Test-only observer on the producing thread, before a matching record reaches the queue.
//! A synthetic fixture consumes its own record to avoid leaving a worker on a removed home.

use std::cell::RefCell;
use std::path::PathBuf;

use rusqlite::Connection;

use super::{Call, Record, Use};

type Observer = (PathBuf, Box<dyn FnOnce(bool)>);

thread_local! {
    static OBSERVER: RefCell<Option<Observer>> = const { RefCell::new(None) };
}

pub(super) fn intercept(record: &Record) -> bool {
    let (call, acted) = match record {
        Record::Blocked(call) | Record::Refused(call) => (call, false),
        Record::Acted(call) | Record::Filled(call) => (call, true),
        Record::Used(_) | Record::Answered(_) | Record::Barrier(_) => return false,
    };
    let observer = OBSERVER.with(|slot| {
        let matches = slot
            .borrow()
            .as_ref()
            .is_some_and(|(home, _)| home == &call.guard_home);
        if matches {
            slot.borrow_mut().take()
        } else {
            None
        }
    });
    if let Some((_, observe)) = observer {
        observe(acted);
        true
    } else {
        false
    }
}

pub(crate) fn observe_next<T>(
    home: PathBuf,
    observe: impl FnOnce(bool) + 'static,
    run: impl FnOnce() -> T,
) -> (T, bool) {
    struct ClearObservation;

    impl Drop for ClearObservation {
        fn drop(&mut self) {
            OBSERVER.with(|slot| {
                let _ = slot.borrow_mut().take();
            });
        }
    }

    OBSERVER.with(|slot| {
        assert!(slot.borrow().is_none(), "nested browser strip observer");
        *slot.borrow_mut() = Some((home, Box::new(observe)));
    });
    let _clear = ClearObservation;
    let result = run();
    let observed = OBSERVER.with(|slot| slot.borrow().is_none());
    (result, observed)
}

impl Use {
    /// Writes the use as the recorder does for one that happened at `at_ms`.
    pub(crate) fn write_used_for_test(self, connection: &Connection, at_ms: i64) {
        Record::Used(self)
            .write_in(connection, at_ms)
            .expect("written");
    }
}

impl Call {
    /// Writes the call as the recorder does for one that happened at `at_ms`.
    pub(crate) fn write_acted_for_test(self, connection: &Connection, at_ms: i64) {
        Record::Acted(self)
            .write_in(connection, at_ms)
            .expect("written");
    }
}
