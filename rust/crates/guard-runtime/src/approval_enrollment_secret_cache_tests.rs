use super::{ChangeSignal, SecretCache};
use std::cell::Cell;
use std::rc::Rc;
use std::time::{Duration, Instant};

/// A notification center shared by the "processes" in one test.
#[derive(Clone, Default)]
struct Center {
    posts: Rc<Cell<u64>>,
}

struct Watch {
    center: Center,
    seen: Option<u64>,
}

impl Watch {
    fn on(center: &Center) -> Self {
        Self {
            center: center.clone(),
            seen: None,
        }
    }
}

impl ChangeSignal for Watch {
    fn changed(&mut self) -> bool {
        let posts = self.center.posts.get();
        let changed = self.seen != Some(posts);
        self.seen = Some(posts);
        changed
    }

    fn post(&mut self) {
        self.center.posts.set(self.center.posts.get() + 1);
    }
}

const UNAVAILABLE: &str = "native_approval_secure_state_unavailable";
const INVALID: &str = "native_approval_secure_state_invalid";

fn value(text: &str) -> Result<Option<String>, String> {
    Ok(Some(text.to_owned()))
}

#[test]
fn repeated_reads_reach_the_keychain_once() {
    let center = Center::default();
    let mut cache = SecretCache::new(Watch::on(&center));
    let now = Instant::now();
    let loads = Cell::new(0);
    for step in 0..200u64 {
        let read = cache.read("account", 64, now + Duration::from_millis(step), || {
            loads.set(loads.get() + 1);
            value("state")
        });
        assert_eq!(read, value("state"));
    }
    assert_eq!(loads.get(), 1, "every evaluation used to open the keychain");
}

#[test]
fn an_absent_item_is_remembered_too() {
    let center = Center::default();
    let mut cache = SecretCache::new(Watch::on(&center));
    let now = Instant::now();
    let loads = Cell::new(0);
    for _ in 0..3 {
        let read = cache.read("account", 64, now, || {
            loads.set(loads.get() + 1);
            Ok(None)
        });
        assert_eq!(read, Ok(None));
    }
    assert_eq!(loads.get(), 1);
}

#[test]
fn a_write_in_another_process_is_seen_on_the_next_read() {
    let center = Center::default();
    let mut resident = SecretCache::new(Watch::on(&center));
    let mut command = SecretCache::new(Watch::on(&center));
    let now = Instant::now();
    assert_eq!(resident.read("account", 64, now, || Ok(None)), Ok(None));
    command.write(|| Ok(())).expect("write");
    assert_eq!(
        resident.read("account", 64, now, || value("enrolled")),
        value("enrolled")
    );
}

#[test]
fn a_write_in_this_process_reloads_the_item() {
    let center = Center::default();
    let mut cache = SecretCache::new(Watch::on(&center));
    let now = Instant::now();
    assert_eq!(
        cache.read("account", 64, now, || value("old")),
        value("old")
    );
    cache.write(|| Ok(())).expect("write");
    assert_eq!(
        cache.read("account", 64, now, || value("new")),
        value("new")
    );
}

#[test]
fn a_failed_write_drops_the_copy() {
    let center = Center::default();
    let mut cache = SecretCache::new(Watch::on(&center));
    let now = Instant::now();
    assert_eq!(
        cache.read("account", 64, now, || value("old")),
        value("old")
    );
    assert_eq!(
        cache.write(|| Err(UNAVAILABLE.to_owned())),
        Err(UNAVAILABLE.to_owned())
    );
    assert_eq!(
        cache.read("account", 64, now, || Err(UNAVAILABLE.to_owned())),
        Err(UNAVAILABLE.to_owned()),
        "a write that may have landed leaves no copy to fall back on"
    );
}

#[test]
fn a_busy_keychain_falls_back_to_the_current_copy() {
    let center = Center::default();
    let mut cache = SecretCache::new(Watch::on(&center));
    let now = Instant::now();
    assert_eq!(
        cache.read("account", 64, now, || value("state")),
        value("state")
    );
    let later = now + Duration::from_secs(600);
    assert_eq!(
        cache.read("account", 64, later, || Err(UNAVAILABLE.to_owned())),
        value("state")
    );
}

#[test]
fn a_busy_keychain_after_a_write_elsewhere_is_an_error() {
    let center = Center::default();
    let mut resident = SecretCache::new(Watch::on(&center));
    let mut command = SecretCache::new(Watch::on(&center));
    let now = Instant::now();
    assert_eq!(
        resident.read("account", 64, now, || value("old")),
        value("old")
    );
    command.write(|| Ok(())).expect("write");
    assert_eq!(
        resident.read("account", 64, now, || Err(UNAVAILABLE.to_owned())),
        Err(UNAVAILABLE.to_owned()),
        "the old copy is no longer the item's value"
    );
}

#[test]
fn an_invalid_item_is_never_covered_by_a_copy() {
    let center = Center::default();
    let mut cache = SecretCache::new(Watch::on(&center));
    let now = Instant::now();
    assert_eq!(
        cache.read("account", 64, now, || value("state")),
        value("state")
    );
    let later = now + Duration::from_secs(600);
    assert_eq!(
        cache.read("account", 64, later, || Err(INVALID.to_owned())),
        Err(INVALID.to_owned())
    );
    assert_eq!(
        cache.read("account", 64, later, || Err(UNAVAILABLE.to_owned())),
        Err(UNAVAILABLE.to_owned())
    );
}

#[test]
fn an_old_copy_is_read_again() {
    let center = Center::default();
    let mut cache = SecretCache::new(Watch::on(&center));
    let now = Instant::now();
    assert_eq!(
        cache.read("account", 64, now, || value("old")),
        value("old")
    );
    let later = now + Duration::from_secs(61);
    assert_eq!(
        cache.read("account", 64, later, || value("edited")),
        value("edited")
    );
}

#[test]
fn accounts_and_limits_are_kept_apart() {
    let center = Center::default();
    let mut cache = SecretCache::new(Watch::on(&center));
    let now = Instant::now();
    assert_eq!(
        cache.read("one", 64, now, || value("first")),
        value("first")
    );
    assert_eq!(
        cache.read("two", 64, now, || value("second")),
        value("second")
    );
    assert_eq!(
        cache.read("one", 8, now, || Err(INVALID.to_owned())),
        Err(INVALID.to_owned())
    );
    assert_eq!(
        cache.read("one", 64, now, || value("unused")),
        value("first")
    );
}

#[test]
fn a_process_that_cannot_watch_keeps_no_copy() {
    struct Deaf;
    impl ChangeSignal for Deaf {
        fn changed(&mut self) -> bool {
            true
        }
        fn post(&mut self) {}
    }
    let mut cache = SecretCache::new(Deaf);
    let now = Instant::now();
    let loads = Cell::new(0);
    for _ in 0..3 {
        let _ = cache.read("account", 64, now, || {
            loads.set(loads.get() + 1);
            value("state")
        });
    }
    assert_eq!(loads.get(), 3);
}
