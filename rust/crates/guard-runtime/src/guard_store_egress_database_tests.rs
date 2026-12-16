use super::*;

const ENTRY: &str = "db.example.test:5432:inventory:reader:synthetic-password-1";

#[test]
fn one_specific_entry_lends_its_database() {
    let database = from_text(&format!("# synthetic\n{ENTRY}\n"), None).expect("lent");
    assert_eq!(database.host(), &Host::parse("db.example.test").unwrap());
    assert_eq!(database.port(), 5432);
    assert_eq!(database.user(), "reader");
    assert_eq!(database.name(), "inventory");
}

#[test]
fn escaped_colons_belong_to_the_password() {
    let database = from_text(
        "db.example.test:5432:inventory:reader:synthetic\\:pass\\\\word\r\n",
        None,
    );
    assert!(database.is_some());
}

#[test]
fn an_ambiguous_or_loose_entry_lends_nothing() {
    for text in [
        "",
        "# only a comment\n",
        "*:5432:inventory:reader:synthetic-password-1",
        "db.example.test:*:inventory:reader:synthetic-password-1",
        "db.example.test:5432:*:reader:synthetic-password-1",
        "db.example.test:5432:inventory:*:synthetic-password-1",
        "db.example.test:5432:inventory:reader",
        "db.example.test:5432:inventory:reader:synthetic:extra",
        "db.example.test:port:inventory:reader:synthetic-password-1",
        "localhost:5432:inventory:reader:synthetic-password-1",
        "192.0.2.10:5432:inventory:reader:synthetic-password-1",
        "db.example.test:5432:inventory:reader:short",
    ] {
        assert!(from_text(text, None).is_none(), "{text:?}");
    }
    let two = format!("{ENTRY}\nother.example.test:5432:inventory:reader:synthetic-password-2");
    assert!(from_text(&two, None).is_none());
}

#[test]
fn an_unreadable_authority_lends_nothing() {
    assert!(from_text(ENTRY, Some(b"not a certificate")).is_none());
}

#[cfg(unix)]
#[cfg(unix)]
#[test]
fn only_a_private_file_in_the_home_folder_lends() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().expect("home");
    let path = home.path().join(PASSWORD_FILE);
    assert!(lend(home.path()).is_none());
    std::fs::write(&path, ENTRY).expect("write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("mode");
    assert!(lend(home.path()).is_none());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
    assert!(lend(home.path()).is_some());
}

#[cfg(unix)]
#[test]
fn an_authority_the_broker_cannot_read_lends_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().expect("home");
    let path = home.path().join(PASSWORD_FILE);
    std::fs::write(&path, ENTRY).expect("write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
    // A directory where the authority file belongs fails to read: the
    // public roots do not stand in for it.
    std::fs::create_dir_all(home.path().join(AUTHORITY_FILE)).expect("authority");
    assert!(lend(home.path()).is_none());
}
