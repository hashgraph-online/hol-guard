use super::*;

#[test]
fn authenticated_vault_read_bounds_the_entry_and_wrapping_key() {
    let home = tempfile::tempdir().unwrap();
    #[cfg(windows)]
    crate::resident_state::protect_windows_private_path(home.path(), true, home.path()).unwrap();
    let mut store = EncryptedFileSecretStore::new(home.path());
    store.set_secret("policy-key", "fixture-value").unwrap();
    let mut reader = EncryptedFileSecretStore::new(home.path());
    assert_eq!(
        reader.get_existing_authenticated("policy-key").as_deref(),
        Some("fixture-value")
    );

    let path = store.path_for("policy-key");
    let entry = fs::read(&path).unwrap();
    let key = fs::read(&store.key_path).unwrap();
    let padding = vec![b' '; 4096];
    fs::write(&path, [&entry[..], &padding].concat()).unwrap();
    assert!(reader.get_existing_authenticated("policy-key").is_none());
    fs::write(&path, entry).unwrap();
    fs::write(&store.key_path, [&key[..], &padding].concat()).unwrap();
    let mut reader = EncryptedFileSecretStore::new(home.path());
    assert!(reader.get_existing_authenticated("policy-key").is_none());
}
