use std::cell::RefCell;
use std::collections::BTreeMap;

use zeroize::Zeroizing;

use super::*;

pub(crate) const VALUE: &str = "correct horse battery";
pub(crate) const SITE: &str = "https://shop.example.test";

/// A keychain in memory. `broken` refuses every call.
#[derive(Default)]
pub(crate) struct FakeKeychain {
    pub(crate) records: RefCell<BTreeMap<String, String>>,
    pub(crate) broken: bool,
}

impl FakeKeychain {
    fn check(&self) -> Result<(), String> {
        if self.broken {
            return Err("native_secret_store_unavailable".to_owned());
        }
        Ok(())
    }
}

impl Keychain for FakeKeychain {
    fn read(&self, account: &str) -> Result<Option<Zeroizing<String>>, String> {
        self.check()?;
        Ok(self
            .records
            .borrow()
            .get(account)
            .cloned()
            .map(Zeroizing::new))
    }

    fn write(&self, account: &str, record: &str) -> Result<(), String> {
        self.check()?;
        self.records
            .borrow_mut()
            .insert(account.to_owned(), record.to_owned());
        Ok(())
    }

    fn delete(&self, account: &str) -> Result<(), String> {
        self.check()?;
        self.records.borrow_mut().remove(account);
        Ok(())
    }
}

fn save(home: &Path, keychain: &FakeKeychain, name: &str) -> Result<Entry, String> {
    add(
        home,
        keychain,
        name,
        SITE,
        &Zeroizing::new(VALUE.to_owned()),
        false,
    )
}

#[test]
fn a_saved_secret_comes_back_with_its_site_and_leaves_no_value_on_disk() {
    let home = tempfile::tempdir().unwrap();
    let keychain = FakeKeychain::default();
    save(home.path(), &keychain, "shop").unwrap();

    let saved = read(home.path(), &keychain, "shop").unwrap().unwrap();
    assert_eq!((saved.site.as_str(), saved.value.as_str()), (SITE, VALUE));
    assert!(read(home.path(), &keychain, "other").unwrap().is_none());
    for file in fs::read_dir(home.path().join(DIR)).unwrap() {
        let text = fs::read_to_string(file.unwrap().path()).unwrap();
        assert!(!text.contains(VALUE));
    }
}

#[test]
fn the_first_secret_of_a_new_folder_is_read_back_and_removed() {
    let dir = tempfile::tempdir().unwrap();
    // The folder does not exist yet and is spelled another way than its real path.
    let home = dir.path().join("new").join(".");
    let keychain = FakeKeychain::default();
    save(&home, &keychain, "demo").unwrap();
    let real = std::fs::canonicalize(&home).unwrap();
    assert!(read(&real, &keychain, "demo").unwrap().is_some());
    assert!(remove(&real, &keychain, "demo").unwrap());
    assert!(read(&real, &keychain, "demo").unwrap().is_none());
}

#[test]
fn editing_the_list_cannot_send_a_secret_to_another_site() {
    let home = tempfile::tempdir().unwrap();
    let keychain = FakeKeychain::default();
    save(home.path(), &keychain, "shop").unwrap();
    let path = home.path().join(DIR).join(FILE);
    let edited = fs::read_to_string(&path)
        .unwrap()
        .replace(SITE, "https://evil.example.test");
    fs::write(&path, edited).unwrap();

    let saved = read(home.path(), &keychain, "shop").unwrap().unwrap();
    assert_eq!(saved.site, SITE);
}

#[test]
fn a_saved_name_keeps_its_site_until_it_is_removed() {
    let home = tempfile::tempdir().unwrap();
    let keychain = FakeKeychain::default();
    save(home.path(), &keychain, "shop").unwrap();
    let again = add(
        home.path(),
        &keychain,
        "shop",
        "https://evil.example.test",
        &Zeroizing::new(VALUE.to_owned()),
        false,
    );
    assert_eq!(again.unwrap_err(), "browser_secret_exists");

    assert_eq!(remove(home.path(), &keychain, "shop"), Ok(true));
    assert!(keychain.records.borrow().is_empty());
    assert_eq!(remove(home.path(), &keychain, "shop"), Ok(false));
    assert!(entries(home.path()).unwrap().is_empty());
}

#[test]
fn an_approval_counts_for_the_named_site_only_and_ends_with_the_secret() {
    let home = tempfile::tempdir().unwrap();
    let keychain = FakeKeychain::default();
    assert!(!save(home.path(), &keychain, "shop").unwrap().approved);
    let known = || entry(home.path(), "shop").unwrap().unwrap();
    let approved = || known().approved;

    let elsewhere = Entry {
        site: "https://evil.example.test".to_owned(),
        ..known()
    };
    mark_approved(home.path(), &elsewhere).unwrap();
    assert!(!approved());
    let first = known();
    mark_approved(home.path(), &first).unwrap();
    assert!(approved());

    remove(home.path(), &keychain, "shop").unwrap();
    save(home.path(), &keychain, "shop").unwrap();
    assert!(!approved());
    // A card answered for the removed secret does not approve the new one of the same name.
    mark_approved(home.path(), &first).unwrap();
    assert!(!approved());
}

#[test]
fn a_keychain_that_refuses_leaves_the_list_as_it_was() {
    let home = tempfile::tempdir().unwrap();
    let mut keychain = FakeKeychain::default();
    save(home.path(), &keychain, "shop").unwrap();
    keychain.broken = true;
    assert!(save(home.path(), &keychain, "bank").is_err());
    assert!(remove(home.path(), &keychain, "shop").is_err());
    let names: Vec<String> = entries(home.path())
        .unwrap()
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    assert_eq!(names, ["shop"]);
}

#[test]
fn a_damaged_list_is_an_error_not_an_empty_one() {
    let home = tempfile::tempdir().unwrap();
    assert!(entries(home.path()).unwrap().is_empty());
    fs::create_dir_all(home.path().join(DIR)).unwrap();
    fs::write(home.path().join(DIR).join(FILE), "{}").unwrap();
    assert_eq!(entries(home.path()).unwrap_err(), UNREADABLE);
}

#[test]
fn only_a_whole_placeholder_names_a_secret() {
    assert_eq!(named_by(&placeholder("shop-login")), Some("shop-login"));
    for text in [
        "shop-login",
        " {{guard:shop}}",
        "{{guard:shop}} ",
        "{{guard:}}",
        "{{guard:Shop}}",
        "{{guard:shop}}{{guard:shop}}",
        "{{guard:../shop}}",
    ] {
        assert_eq!(named_by(text), None, "{text}");
    }
    assert!(mentions_placeholder("x{{guard:shop}}"));
}

#[test]
fn a_site_is_one_origin_and_a_bare_host_means_https() {
    for (named, origin) in [
        ("shop.example.test", "https://shop.example.test"),
        ("https://Shop.Example.test/login?x=1", SITE),
        ("http://shop.example.test", "http://shop.example.test"),
        ("shop.example.test:8443", "https://shop.example.test:8443"),
    ] {
        assert_eq!(site_origin(named).as_deref(), Some(origin), "{named}");
    }
    for named in ["", " ", "file:///etc", "https://a@shop.example.test", "a b"] {
        assert_eq!(site_origin(named), None, "{named}");
    }
}

#[test]
fn a_list_from_before_the_sign_in_choice_reads_back_and_keeps_asking() {
    let home = tempfile::tempdir().unwrap();
    let keychain = FakeKeychain::default();
    let saved = save(home.path(), &keychain, "shop-login").unwrap();
    assert!(!saved.sign_in && saved.typed_at.is_empty());
    let list = fs::read_to_string(home.path().join(DIR).join(FILE)).unwrap();
    assert!(!list.contains("sign_in") && !list.contains("typed_at"));
    // A fill of a secret without the choice changes nothing on disk.
    assert!(note_try(home.path(), "shop-login", 100).unwrap());
    assert_eq!(
        fs::read_to_string(home.path().join(DIR).join(FILE)).unwrap(),
        list
    );
    assert!(!entry(home.path(), "shop-login")
        .unwrap()
        .unwrap()
        .may_try(100));
}
