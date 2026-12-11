//! Who owns a file system object.

use std::path::Path;

use windows_permissions::constants::{AceFlags, AceType, SeObjectType, SecurityInformation};
use windows_permissions::utilities::current_process_sid;
use windows_permissions::wrappers::GetNamedSecurityInfo;
use windows_permissions::{LocalBox, SecurityDescriptor, Sid};

/// Whether `applied` is the current user, LocalSystem or the local
/// Administrators group. Windows Server makes the Administrators group the
/// owner of what an administrator creates; LocalSystem and Administrators can
/// already rewrite anything the user owns.
pub(crate) fn trusted_owner(applied: &Sid, current: &Sid) -> bool {
    applied == current
        || ["S-1-5-18", "S-1-5-32-544"].iter().any(|sid| {
            sid.parse::<LocalBox<Sid>>()
                .is_ok_and(|trusted| applied == trusted.as_ref())
        })
}

/// Whether the object at `path` is owned by the current user, the Windows
/// counterpart of comparing a Unix `st_uid` with `getuid()`. `false` when the
/// owner cannot be read.
pub fn owned_by_current_user(path: &Path) -> bool {
    let Ok(current) = current_process_sid() else {
        return false;
    };
    GetNamedSecurityInfo(
        path.as_os_str(),
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Owner,
    )
    .ok()
    .is_some_and(|descriptor| {
        descriptor
            .owner()
            .is_some_and(|owner| trusted_owner(owner, current.as_ref()))
    })
}

/// A stronger ownership proof for *workspace identity*: only the calling
/// process's own SID qualifies, not LocalSystem or Administrators. Those
/// privileged owners are accepted by the separate mutability checks above,
/// but may also own unrelated shared and system directories.
/// An unreadable or absent owner fails closed.
pub fn owned_exactly_by_current_user(path: &Path) -> bool {
    let Ok(current) = current_process_sid() else {
        return false;
    };
    GetNamedSecurityInfo(
        path.as_os_str(),
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Owner,
    )
    .ok()
    .is_some_and(|descriptor| {
        descriptor
            .owner()
            .is_some_and(|owner| owner == current.as_ref())
    })
}

/// Access rights that change an object or what it contains: write, append,
/// extended attributes, delete child, attributes, delete, change access,
/// take ownership, and the generic write and all rights.
const WRITE_RIGHTS: u32 = 0x0002
    | 0x0004
    | 0x0010
    | 0x0040
    | 0x0100
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000
    | 0x1000_0000
    | 0x4000_0000;

/// Whether no account other than the current user, LocalSystem or the
/// local Administrators group is allowed to change the object at `path`,
/// the Windows counterpart of a Unix mode with no group or other write
/// bit. Entries that only pass to children are skipped; a missing access
/// list grants everyone everything. `false` when the list cannot be read.
pub fn writable_only_by_trusted(path: &Path) -> bool {
    let Ok(current) = current_process_sid() else {
        return false;
    };
    let Ok(descriptor) = GetNamedSecurityInfo(
        path.as_os_str(),
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl | SecurityInformation::Owner,
    ) else {
        return false;
    };
    let Some(dacl) = descriptor.dacl() else {
        return false;
    };
    // `OWNER RIGHTS` (S-1-3-4) grants its rights to whoever owns the object,
    // so it is trusted exactly when the owner is. Python's
    // `mkdir(mode=0o700)` writes such an entry beside LocalSystem and
    // Administrators, and an elevated token makes Administrators the owner.
    let owner_trusted = descriptor
        .owner()
        .is_some_and(|owner| trusted_owner(owner, current.as_ref()));
    let owner_rights = "S-1-3-4".parse::<LocalBox<Sid>>().ok();
    (0..dacl.len()).all(|index| {
        let Some(ace) = dacl.get_ace(index) else {
            return false;
        };
        if matches!(
            ace.ace_type(),
            AceType::ACCESS_DENIED_ACE_TYPE
                | AceType::ACCESS_DENIED_CALLBACK_ACE_TYPE
                | AceType::ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE
                | AceType::ACCESS_DENIED_OBJECT_ACE_TYPE
        ) || ace.flags().contains(AceFlags::InheritOnly)
            || ace.mask().bits() & WRITE_RIGHTS == 0
        {
            return true;
        }
        ace.sid().is_some_and(|sid| {
            trusted_owner(sid, current.as_ref())
                || (owner_trusted
                    && owner_rights
                        .as_ref()
                        .is_some_and(|rights| sid == rights.as_ref()))
        })
    })
}

/// Rights that let an account remove or rename the object, or anything inside
/// it, or rewrite who may: delete, delete child, change access, take
/// ownership, and the generic write and all rights. Creating a new entry
/// (`FILE_ADD_SUBDIRECTORY`, `FILE_ADD_FILE`) cannot replace one that exists,
/// so it is not counted.
const REPLACE_RIGHTS: u32 =
    0x0040 | 0x0001_0000 | 0x0004_0000 | 0x0008_0000 | 0x1000_0000 | 0x4000_0000;

/// Whether no account other than the current user, LocalSystem, the local
/// Administrators group or TrustedInstaller owns the directory at `path` or
/// may delete, rename or re-permission it or an entry inside it. This is the
/// check for the directories above a user's profile, such as `C:\Users` and
/// the drive root: Windows lets every user create folders in a drive root,
/// but no other account may move an existing one. Entries that only pass to
/// children are skipped; a missing access list grants everyone everything.
/// `OWNER RIGHTS` counts as the owner, which must itself be trusted, the same
/// rule [`writable_only_by_trusted`] applies. `false` when the security
/// information cannot be read.
pub fn closed_to_replacement(path: &Path) -> bool {
    let Ok(current) = current_process_sid() else {
        return false;
    };
    GetNamedSecurityInfo(
        path.as_os_str(),
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl | SecurityInformation::Owner,
    )
    .ok()
    .is_some_and(|descriptor| descriptor_closed_to_replacement(&descriptor, current.as_ref()))
}

/// The decision of [`closed_to_replacement`] over an already read descriptor.
pub(crate) fn descriptor_closed_to_replacement(
    descriptor: &SecurityDescriptor,
    current: &Sid,
) -> bool {
    let installer = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        .parse::<LocalBox<Sid>>()
        .ok();
    let trusted = |sid: &Sid| {
        trusted_owner(sid, current)
            || installer
                .as_ref()
                .is_some_and(|installer| sid == installer.as_ref())
    };
    let Some(dacl) = descriptor.dacl() else {
        return false;
    };
    // `OWNER RIGHTS` (S-1-3-4) grants its rights to whoever owns the object,
    // so it is trusted exactly when the owner is. Python's
    // `mkdir(mode=0o700)` writes such an entry beside LocalSystem and
    // Administrators and none for the user, and an elevated token makes
    // Administrators the owner. No other SID is added to the trusted set.
    let owner_trusted = descriptor.owner().is_some_and(&trusted);
    let owner_rights = "S-1-3-4".parse::<LocalBox<Sid>>().ok();
    owner_trusted
        && (0..dacl.len()).all(|index| {
            let Some(ace) = dacl.get_ace(index) else {
                return false;
            };
            matches!(
                ace.ace_type(),
                AceType::ACCESS_DENIED_ACE_TYPE
                    | AceType::ACCESS_DENIED_CALLBACK_ACE_TYPE
                    | AceType::ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE
                    | AceType::ACCESS_DENIED_OBJECT_ACE_TYPE
            ) || ace.flags().contains(AceFlags::InheritOnly)
                || ace.mask().bits() & REPLACE_RIGHTS == 0
                || ace.sid().is_some_and(|sid| {
                    trusted(sid)
                        || owner_rights
                            .as_ref()
                            .is_some_and(|rights| sid == rights.as_ref())
                })
        })
}

/// Create `path` owned by the current user with a protected access list
/// that grants only that user, inherited by everything created inside. An
/// elevated token would otherwise make the Administrators group the owner.
/// Returns whether this call created the directory.
pub fn create_owner_only_directory(path: &Path) -> std::io::Result<bool> {
    let user = current_process_sid()?.to_string();
    let descriptor = format!("O:{user}D:P(A;OICI;FA;;;{user})")
        .parse::<LocalBox<SecurityDescriptor>>()
        .map_err(std::io::Error::other)?;
    crate::create_private_directory(path, &descriptor)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNRELATED_USER: &str = "S-1-5-21-1-2-3-1001";
    /// What Python's `mkdir(mode=0o700)` writes on Windows: OWNER RIGHTS,
    /// LocalSystem and Administrators, and no entry for the user.
    const PYTHON_MKDIR: &str = "(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    fn closed(owner: &str, dacl: &str) -> bool {
        let current = current_process_sid().expect("current sid");
        let descriptor = format!("O:{owner}D:P{dacl}")
            .parse::<LocalBox<SecurityDescriptor>>()
            .expect("descriptor");
        descriptor_closed_to_replacement(&descriptor, current.as_ref())
    }

    #[test]
    fn owner_rights_close_a_directory_when_the_owner_is_trusted() {
        let user = current_process_sid().expect("current sid").to_string();
        for owner in [user.as_str(), "BA", "SY"] {
            assert!(closed(owner, PYTHON_MKDIR), "{owner}");
        }
    }

    #[test]
    fn owner_rights_do_not_vouch_for_an_untrusted_owner() {
        assert!(!closed(UNRELATED_USER, PYTHON_MKDIR));
        assert!(!closed(UNRELATED_USER, "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
    }

    #[test]
    fn another_entry_that_can_replace_the_directory_keeps_it_open() {
        let user = current_process_sid().expect("current sid").to_string();
        for extra in [
            "(A;;SD;;;AU)",
            "(A;;0x40;;;AU)",
            "(A;;WD;;;BU)",
            "(A;;FA;;;WD)",
        ] {
            assert!(!closed(&user, &format!("{PYTHON_MKDIR}{extra}")), "{extra}");
        }
        // Inherit-only entries, create-only rights and denials stay closed.
        for extra in ["(A;OICIIO;FA;;;AU)", "(A;;0x4;;;AU)", "(D;;FA;;;AU)"] {
            assert!(closed(&user, &format!("{PYTHON_MKDIR}{extra}")), "{extra}");
        }
    }

    #[test]
    fn a_missing_access_list_is_never_closed() {
        let current = current_process_sid().expect("current sid");
        let descriptor = "O:BA"
            .parse::<LocalBox<SecurityDescriptor>>()
            .expect("descriptor");
        assert!(!descriptor_closed_to_replacement(
            &descriptor,
            current.as_ref()
        ));
    }
}
