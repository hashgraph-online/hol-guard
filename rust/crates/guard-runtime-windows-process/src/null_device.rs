//! Whether a low-privilege sandbox may open the null device.
//!
//! Windows 11 lets every AppContainer open `NUL`. Windows Server 2025 leaves
//! the low-privilege kind out of the device's access list, so a program in one
//! cannot start a child whose input or output is discarded.

use std::os::windows::fs::OpenOptionsExt;

use windows_permissions::constants::{AceFlags, AceType, SeObjectType, SecurityInformation};
use windows_permissions::wrappers::GetSecurityInfo;
use windows_permissions::{LocalBox, SecurityDescriptor, Sid};

/// `ALL RESTRICTED APPLICATION PACKAGES`, the group a low-privilege container
/// is judged by.
const RESTRICTED_PACKAGES: &str = "S-1-15-2-2";
const READ_CONTROL: u32 = 0x0002_0000;
/// `FILE_READ_DATA` and `FILE_WRITE_DATA`.
const READ_AND_WRITE: u32 = 0x0001 | 0x0002;

/// Whether a low-privilege AppContainer may read and write the null device.
/// `false` when its access list cannot be read.
pub fn low_privilege_container_opens_null_device() -> bool {
    std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL)
        .open(r"\\.\NUL")
        .ok()
        .and_then(|device| {
            GetSecurityInfo(
                &device,
                SeObjectType::SE_FILE_OBJECT,
                SecurityInformation::Dacl,
            )
            .ok()
        })
        .is_some_and(|descriptor| grants_restricted_packages(&descriptor))
}

fn grants_restricted_packages(descriptor: &SecurityDescriptor) -> bool {
    let (Some(dacl), Ok(packages)) = (
        descriptor.dacl(),
        RESTRICTED_PACKAGES.parse::<LocalBox<Sid>>(),
    ) else {
        return false;
    };
    (0..dacl.len()).any(|index| {
        dacl.get_ace(index).is_some_and(|ace| {
            ace.ace_type() == AceType::ACCESS_ALLOWED_ACE_TYPE
                && !ace.flags().contains(AceFlags::InheritOnly)
                && ace.mask().bits() & READ_AND_WRITE == READ_AND_WRITE
                && ace.sid().is_some_and(|sid| sid == packages.as_ref())
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grants(access: &str) -> bool {
        let descriptor: LocalBox<SecurityDescriptor> = access.parse().unwrap();
        grants_restricted_packages(&descriptor)
    }

    #[test]
    fn only_a_grant_to_restricted_packages_opens_the_device() {
        assert!(grants(
            "D:(A;;0x1201bf;;;WD)(A;;0x1201bf;;;AC)(A;;0x1201bf;;;S-1-15-2-2)"
        ));
        for access in [
            // Everyone and ordinary containers only.
            "D:(A;;0x1201bf;;;WD)(A;;0x1201bf;;;AC)",
            // Read without write.
            "D:(A;;0x1200a9;;;S-1-15-2-2)",
            "D:(D;;0x1201bf;;;S-1-15-2-2)",
            "D:(A;OICIIO;0x1201bf;;;S-1-15-2-2)",
        ] {
            assert!(!grants(access), "{access}");
        }
    }
}
