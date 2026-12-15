use std::fs;
use std::path::Path;

use windows_permissions::constants::{SeObjectType, SecurityInformation};
use windows_permissions::utilities::current_process_sid;
use windows_permissions::wrappers::{GetNamedSecurityInfo, SetNamedSecurityInfo};
use windows_permissions::{LocalBox, SecurityDescriptor};

use super::EncryptedFileSecretStore;

fn private_home() -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    crate::resident_state::protect_windows_private_path(home.path(), true, home.path()).unwrap();
    home
}

fn file_security(path: &Path) -> std::ffi::OsString {
    GetNamedSecurityInfo(
        path.as_os_str(),
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl | SecurityInformation::Owner | SecurityInformation::ProtectedDacl,
    )
    .unwrap()
    .as_sddl()
    .unwrap()
}

#[test]
fn windows_authenticated_vault_read_does_not_create_or_repair_state() {
    let home = private_home();
    let mut reader = EncryptedFileSecretStore::new(home.path());
    assert!(reader.get_existing_authenticated("fixture-entry").is_none());
    assert!(!reader.base_dir.exists());

    let mut writer = EncryptedFileSecretStore::new(home.path());
    writer.set_secret("fixture-entry", "fixture-value").unwrap();
    let entry = writer.path_for("fixture-entry");
    let entry_acl = file_security(&entry);
    let key_acl = file_security(&writer.key_path);
    assert_eq!(
        reader
            .get_existing_authenticated("fixture-entry")
            .as_deref(),
        Some("fixture-value"),
    );
    assert_eq!(file_security(&entry), entry_acl);
    assert_eq!(file_security(&writer.key_path), key_acl);

    let owner = current_process_sid().unwrap();
    let unsafe_acl = format!("D:P(A;;FA;;;{owner})(A;;FA;;;SY)(A;;FR;;;WD)");
    let descriptor: LocalBox<SecurityDescriptor> = unsafe_acl.parse().unwrap();
    SetNamedSecurityInfo(
        writer.key_path.as_os_str(),
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl | SecurityInformation::ProtectedDacl,
        None,
        None,
        descriptor.dacl(),
        None,
    )
    .unwrap();

    let key_acl = file_security(&writer.key_path);
    let key_bytes = fs::read(&writer.key_path).unwrap();
    assert!(reader.get_existing_authenticated("fixture-entry").is_none());
    assert_eq!(file_security(&writer.key_path), key_acl);
    assert_eq!(fs::read(&writer.key_path).unwrap(), key_bytes);
}
