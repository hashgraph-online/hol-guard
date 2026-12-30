use std::collections::BTreeMap;
use std::sync::Mutex;

use serde_json::json;

use super::*;
use crate::secret_store_platform;

const SITE: &str = "example-shop.com";
const DAY: i64 = 24 * 60 * 60;

/// A secret store that writes `writes` more records and removes nothing while `is_stuck`.
struct Failing {
    drawer: Drawer,
    writes: std::cell::Cell<usize>,
    is_stuck: std::cell::Cell<bool>,
}

impl Vault for Failing {
    fn read(&self, account: &str) -> Result<Option<Zeroizing<String>>, String> {
        self.drawer.read(account)
    }

    fn write(&self, account: &str, record: &str) -> Result<(), String> {
        let left = self.writes.get().checked_sub(1).ok_or("full")?;
        self.writes.set(left);
        self.drawer.write(account, record)
    }

    fn delete(&self, account: &str) -> Result<(), String> {
        if self.is_stuck.get() {
            return Err("stuck".to_owned());
        }
        self.drawer.delete(account)
    }
}

#[derive(Default)]
pub(crate) struct Drawer(Mutex<BTreeMap<String, String>>);

impl Vault for Drawer {
    fn read(&self, account: &str) -> Result<Option<Zeroizing<String>>, String> {
        let found = self.0.lock().unwrap().get(account).cloned();
        Ok(found.map(Zeroizing::new))
    }

    fn write(&self, account: &str, record: &str) -> Result<(), String> {
        assert!(record.len() <= secret_store_platform::MAX_SECRET_BYTES);
        assert!(!record.is_empty() && !record.chars().any(char::is_control));
        let mut held = self.0.lock().unwrap();
        held.insert(account.to_owned(), record.to_owned());
        Ok(())
    }

    fn delete(&self, account: &str) -> Result<(), String> {
        self.0.lock().unwrap().remove(account);
        Ok(())
    }
}

impl Vault for std::sync::Arc<Drawer> {
    fn read(&self, account: &str) -> Result<Option<Zeroizing<String>>, String> {
        self.as_ref().read(account)
    }

    fn write(&self, account: &str, record: &str) -> Result<(), String> {
        self.as_ref().write(account, record)
    }

    fn delete(&self, account: &str) -> Result<(), String> {
        self.as_ref().delete(account)
    }
}

impl Drawer {
    pub(crate) fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

fn cookie(value: &str) -> Vec<Value> {
    vec![json!({"name": "sid", "value": value, "domain": ".example-shop.com"})]
}

#[test]
fn a_kept_sign_in_comes_back_until_it_is_forgotten() {
    let home = tempfile::tempdir().unwrap();
    let vault = Drawer::default();
    let home = home.path();
    assert_eq!(take_out(&vault, home, SITE, 0), Ok(None));
    assert_eq!(
        keep(&vault, home, SITE, &cookie("planted-one"), true, 5),
        Ok(true)
    );
    assert_eq!(
        take_out(&vault, home, SITE, 9),
        Ok(Some(cookie("planted-one")))
    );
    assert_eq!(take_out(&vault, home, "example-bank.com", 9), Ok(None));
    let listed = sites(home).unwrap();
    assert_eq!((listed[0].kept_unix, listed[0].used_unix), (5, 9));

    assert_eq!(forget(&vault, home, SITE), Ok(true));
    assert_eq!(vault.len(), 0);
    assert_eq!(sites(home), Ok(Vec::new()));
    assert_eq!(forget(&vault, home, SITE), Ok(false));
    // A browser that still runs does not bring it back.
    assert_eq!(
        keep(&vault, home, SITE, &cookie("two"), false, 10),
        Ok(false)
    );
    assert_eq!(take_out(&vault, home, SITE, 10), Ok(None));
}

#[test]
fn the_list_on_disk_has_no_cookie_in_it() {
    let home = tempfile::tempdir().unwrap();
    let vault = Drawer::default();
    keep(&vault, home.path(), SITE, &cookie("planted-one"), true, 5).unwrap();
    let written = fs::read_to_string(home.path().join(DIR).join(FILE)).unwrap();
    assert!(written.contains(SITE));
    assert!(!written.contains("planted-one") && !written.contains("sid"));
}

#[test]
fn a_large_sign_in_is_split_and_shrinks_without_leaving_a_part_behind() {
    let home = tempfile::tempdir().unwrap();
    let vault = Drawer::default();
    let large = cookie(&"é".repeat(2 * PART_BYTES));
    keep(&vault, home.path(), SITE, &large, true, 5).unwrap();
    assert!(vault.len() > 3);
    assert_eq!(take_out(&vault, home.path(), SITE, 6), Ok(Some(large)));
    keep(&vault, home.path(), SITE, &cookie("small"), false, 7).unwrap();
    assert_eq!(vault.len(), 1);
    let too_large = cookie(&"a".repeat((MAX_PARTS + 1) * PART_BYTES));
    assert_eq!(
        keep(&vault, home.path(), SITE, &too_large, false, 8),
        Err(TOO_LARGE.to_owned())
    );
    let left = take_out(&vault, home.path(), SITE, 9);
    assert_eq!(left, Ok(Some(cookie("small"))));
}

#[test]
fn a_sign_in_nobody_used_for_a_month_is_gone() {
    let home = tempfile::tempdir().unwrap();
    let vault = Drawer::default();
    keep(&vault, home.path(), SITE, &cookie("one"), true, 0).unwrap();
    assert!(take_out(&vault, home.path(), SITE, 29 * DAY)
        .unwrap()
        .is_some());
    assert_eq!(take_out(&vault, home.path(), SITE, 60 * DAY), Ok(None));
    assert_eq!(vault.len(), 0);
    assert_eq!(sites(home.path()), Ok(Vec::new()));
}

#[test]
fn a_list_nobody_can_read_signs_nobody_in() {
    let home = tempfile::tempdir().unwrap();
    let vault = Drawer::default();
    keep(&vault, home.path(), SITE, &cookie("one"), true, 0).unwrap();
    fs::write(home.path().join(DIR).join(FILE), "{").unwrap();
    assert_eq!(take_out(&vault, home.path(), SITE, 1), Ok(None));
    // "Forget" says that it could not, rather than that nothing was kept.
    assert!(forget(&vault, home.path(), SITE).is_err());
}

#[test]
fn a_cookie_with_any_character_comes_back_the_same() {
    let home = tempfile::tempdir().unwrap();
    let vault = Drawer::default();
    let odd = cookie("tab\t line\n del\u{7f} next\u{85} \u{9f} \\ \" \u{e9}");
    assert_eq!(keep(&vault, home.path(), SITE, &odd, true, 1), Ok(true));
    assert_eq!(take_out(&vault, home.path(), SITE, 2), Ok(Some(odd)));
}

#[test]
fn a_list_that_cannot_be_read_is_never_reported_as_forgotten() {
    let home = tempfile::tempdir().unwrap();
    let vault = Drawer::default();
    keep(&vault, home.path(), SITE, &cookie("one"), true, 1).unwrap();
    fs::write(home.path().join(DIR).join(FILE), "{").unwrap();
    assert_eq!(
        forget(&vault, home.path(), SITE),
        Err(UNREADABLE.to_owned())
    );
}

#[test]
fn a_newer_copy_that_cannot_be_written_leaves_the_old_one_whole() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let vault = Failing {
        drawer: Drawer::default(),
        writes: 9.into(),
        is_stuck: false.into(),
    };
    let first = cookie(&"a".repeat(2 * PART_BYTES));
    keep(&vault, home, SITE, &first, true, 1).unwrap();
    let parts = vault.drawer.len();
    assert!(parts > 1);
    // The second copy fails after its first part, once with a store that also removes nothing.
    for is_stuck in [false, true] {
        vault.is_stuck.set(is_stuck);
        vault.writes.set(1);
        let second = cookie(&"b".repeat(2 * PART_BYTES));
        assert!(keep(&vault, home, SITE, &second, false, 2).is_err());
        assert_eq!(vault.drawer.len(), parts + usize::from(is_stuck));
        assert_eq!(take_out(&vault, home, SITE, 3), Ok(Some(first.clone())));
    }
    // "Forget" does not say yes while anything is left, and then takes that part too.
    assert!(forget(&vault, home, SITE).is_err());
    assert!(is_kept(home, SITE));
    vault.is_stuck.set(false);
    assert_eq!(forget(&vault, home, SITE), Ok(true));
    assert_eq!(vault.drawer.len(), 0);
}

#[test]
fn a_part_that_could_not_be_removed_goes_with_the_next_change() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let vault = Failing {
        drawer: Drawer::default(),
        writes: 9.into(),
        is_stuck: true.into(),
    };
    keep(&vault, home, SITE, &cookie("one"), true, 1).unwrap();
    keep(&vault, home, SITE, &cookie("two"), false, 2).unwrap();
    assert_eq!(vault.drawer.len(), 2);
    vault.is_stuck.set(false);
    keep(&vault, home, SITE, &cookie("three"), false, 3).unwrap();
    assert_eq!(vault.drawer.len(), 1);
    assert_eq!(take_out(&vault, home, SITE, 4), Ok(Some(cookie("three"))));
}

#[test]
fn a_site_nobody_uses_any_more_takes_no_place_on_a_full_list() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let vault = Drawer::default();
    for at in 0..MAX_SITES {
        let site = format!("shop-{at}.example");
        keep(&vault, home, &site, &cookie("one"), true, 20 * DAY).unwrap();
    }
    let one_more = |now| keep(&vault, home, SITE, &cookie("one"), true, now);
    assert_eq!(one_more(21 * DAY), Err(TOO_MANY.to_owned()));
    assert_eq!(one_more(60 * DAY), Ok(true));
    assert_eq!(sites(home).unwrap().len(), 1);
    assert_eq!(vault.len(), 1);
}
