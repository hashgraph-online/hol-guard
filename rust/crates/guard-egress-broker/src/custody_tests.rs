use super::*;

#[test]
fn the_authority_is_created_once_and_loaded_after() {
    let home = tempfile::tempdir().unwrap();
    let first = load_or_create(home.path()).unwrap();
    let second = load_or_create(home.path()).unwrap();
    assert_eq!(first.certificate_der(), second.certificate_der());
}

#[cfg(unix)]
#[test]
fn custody_files_and_directory_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    load_or_create(home.path()).unwrap();
    let directory = custody_directory(home.path());
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&directory), 0o700);
    assert_eq!(mode(&directory.join(KEY_FILE)), 0o600);
    assert_eq!(mode(&directory.join(CERTIFICATE_FILE)), 0o600);
}

#[cfg(unix)]
#[test]
fn an_authority_others_could_have_planted_is_replaced() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let first = load_or_create(home.path()).unwrap();
    let key = custody_directory(home.path()).join(KEY_FILE);
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o666)).unwrap();
    let second = load_or_create(home.path()).unwrap();
    assert_ne!(first.certificate_der(), second.certificate_der());
    let mode = std::fs::metadata(&key).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn a_damaged_authority_is_replaced() {
    let home = tempfile::tempdir().unwrap();
    let first = load_or_create(home.path()).unwrap();
    std::fs::write(custody_directory(home.path()).join(KEY_FILE), b"damaged").unwrap();
    let second = load_or_create(home.path()).unwrap();
    assert_ne!(first.certificate_der(), second.certificate_der());
    // A truncated certificate beside a good key is replaced too.
    let certificate = custody_directory(home.path()).join(CERTIFICATE_FILE);
    std::fs::write(&certificate, &second.certificate_der()[..64]).unwrap();
    let third = load_or_create(home.path()).unwrap();
    assert_ne!(second.certificate_der(), third.certificate_der());
    assert_eq!(
        std::fs::read(&certificate).unwrap(),
        third.certificate_der()
    );
}

#[cfg(unix)]
#[test]
fn a_custody_directory_others_can_enter_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let directory = custody_directory(home.path());
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        load_or_create(home.path()).err(),
        Some(AuthorityError::Custody)
    );
}
