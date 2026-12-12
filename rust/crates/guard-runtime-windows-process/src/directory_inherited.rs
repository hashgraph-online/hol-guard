//! Tighten an inherited file ACL without opening data for use or creating
//! a replacement. The caller must still perform a strict private read.
use super::super::private_files::validated_link_count;
use super::*;
use windows_permissions::constants::{AceFlags, AceType, SeObjectType, SecurityInformation};
use windows_permissions::utilities::current_process_sid;
use windows_permissions::wrappers::{GetSecurityInfo, SetSecurityInfo};

impl PrivateDirectoryBinding {
    pub fn protect_inherited_file(&self, name: &OsStr) -> io::Result<()> {
        let mut file = open_raw(&self.child_path(name)?, false, 0, false)?;
        let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
        if validated_link_count(&file, false)? != 1 {
            return Err(denied());
        }
        let current = current_process_sid().map_err(|_| denied())?;
        let applied = GetSecurityInfo(
            &file,
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Owner | SecurityInformation::Dacl,
        )
        .map_err(|_| denied())?;
        if applied.owner() != Some(current.as_ref())
            || applied
                .as_sddl()
                .map_err(|_| denied())?
                .to_string_lossy()
                .contains("D:P")
        {
            return Err(denied());
        }
        let acl = applied.dacl().ok_or_else(denied)?;
        if acl.len() == 0
            || !(0..acl.len()).all(|n| {
                acl.get_ace(n).is_some_and(|entry| {
                    entry.flags().contains(AceFlags::Inherited)
                        && entry.ace_type() == AceType::ACCESS_ALLOWED_ACE_TYPE
                })
            })
        {
            return Err(denied());
        }
        let sid = current.to_string();
        let private = format!("O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)")
            .parse::<windows_permissions::LocalBox<SecurityDescriptor>>()
            .map_err(|_| denied())?;
        SetSecurityInfo(
            &mut file,
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Dacl | SecurityInformation::ProtectedDacl,
            None,
            None,
            Some(private.dacl().ok_or_else(denied)?),
            None,
        )
        .map_err(|_| denied())?;
        verify_private_file(&file)
    }
}
