//! The message bus of the person's own session, for the Linux secret store.
//!
//! Guard's background service starts from a cleaned environment, so that an
//! agent cannot hand it a message bus of its own. A process that an agent
//! started may still name one. The person's saved secrets and kept sign-ins
//! must not go there, and "Forget" on the dashboard must reach them. The system
//! keeps one bus for each person at a fixed place, below a folder only the
//! system can write to. That place is used, and never an address from the
//! caller that started the service.

use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Names of the person's own secrets. Guard's approval keys are not among
/// them: their reach stays what it was.
const PERSONS_SECRETS: &str = "org.hashgraphonline.hol-guard.user-secrets";

/// Where the system keeps the folder of each person who is signed in.
#[cfg(target_os = "linux")]
const FOLDERS: &str = "/run/user";

/// `secret-tool`, ready to reach the store that holds `service`.
#[cfg(target_os = "linux")]
pub(super) fn secret_tool(service: &str) -> Command {
    let mut command = Command::new("/usr/bin/secret-tool");
    lend(&mut command, service, Path::new(FOLDERS));
    command
}

/// Gives `command` the person's own bus, whatever address this process was started with.
fn lend(command: &mut Command, service: &str, folders: &Path) {
    if !service.starts_with(PERSONS_SECRETS) {
        return;
    }
    let person = nix::unistd::geteuid().as_raw();
    if let Some(folder) = folder_with_a_bus(folders, person) {
        let mut address = std::ffi::OsString::from("unix:path=");
        address.push(folder.join("bus"));
        command
            .env("DBUS_SESSION_BUS_ADDRESS", address)
            .env("XDG_RUNTIME_DIR", folder);
    }
}

/// The person's folder, when it is theirs alone and holds a bus of theirs.
fn folder_with_a_bus(folders: &Path, person: u32) -> Option<PathBuf> {
    let folder = folders.join(person.to_string());
    let about = std::fs::symlink_metadata(&folder).ok()?;
    if !about.is_dir() || about.uid() != person || about.mode() & 0o077 != 0 {
        return None;
    }
    let bus = std::fs::symlink_metadata(folder.join("bus")).ok()?;
    (bus.file_type().is_socket() && bus.uid() == person).then_some(folder)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    fn person() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    fn folder(folders: &Path, mode: u32) -> PathBuf {
        let folder = folders.join(person().to_string());
        std::fs::create_dir(&folder).unwrap();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(mode)).unwrap();
        folder
    }

    #[test]
    fn the_persons_own_bus_is_found() {
        let folders = tempfile::tempdir().unwrap();
        let own = folder(folders.path(), 0o700);
        let _bus = UnixListener::bind(own.join("bus")).unwrap();
        assert_eq!(folder_with_a_bus(folders.path(), person()), Some(own));
    }

    #[test]
    fn a_folder_others_can_reach_is_not_used() {
        let folders = tempfile::tempdir().unwrap();
        let open = folder(folders.path(), 0o755);
        let _bus = UnixListener::bind(open.join("bus")).unwrap();
        assert_eq!(folder_with_a_bus(folders.path(), person()), None);
    }

    #[test]
    fn a_file_or_a_link_in_place_of_the_bus_is_not_used() {
        let folders = tempfile::tempdir().unwrap();
        let own = folder(folders.path(), 0o700);
        std::fs::write(own.join("bus"), b"").unwrap();
        assert_eq!(folder_with_a_bus(folders.path(), person()), None);
        std::fs::remove_file(own.join("bus")).unwrap();
        let _elsewhere = UnixListener::bind(own.join("other")).unwrap();
        std::os::unix::fs::symlink(own.join("other"), own.join("bus")).unwrap();
        assert_eq!(folder_with_a_bus(folders.path(), person()), None);
    }

    #[test]
    fn no_folder_means_no_bus() {
        let folders = tempfile::tempdir().unwrap();
        assert_eq!(folder_with_a_bus(folders.path(), person()), None);
    }

    #[test]
    fn an_address_the_caller_named_is_replaced() {
        let folders = tempfile::tempdir().unwrap();
        let own = folder(folders.path(), 0o700);
        let _bus = UnixListener::bind(own.join("bus")).unwrap();
        let mut command = Command::new("true");
        command.env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/planted/bus");
        lend(&mut command, PERSONS_SECRETS, folders.path());
        let expected = format!("unix:path={}", own.join("bus").display());
        let named = command
            .get_envs()
            .find(|(name, _)| *name == "DBUS_SESSION_BUS_ADDRESS")
            .and_then(|(_, value)| value);
        assert_eq!(named, Some(std::ffi::OsStr::new(&expected)));
    }

    #[test]
    fn guards_own_keys_keep_the_reach_they_had() {
        let folders = tempfile::tempdir().unwrap();
        let own = folder(folders.path(), 0o700);
        let _bus = UnixListener::bind(own.join("bus")).unwrap();
        let mut command = Command::new("true");
        lend(
            &mut command,
            "org.hashgraphonline.hol-guard.approvals",
            folders.path(),
        );
        assert_eq!(command.get_envs().count(), 0);
        assert!(crate::secret_store_platform::USER_SECRET_NAMESPACE.starts_with(PERSONS_SECRETS));
    }
}
