//! Disconnect local relay credentials without opening the encrypted network journal.
use super::*;
use crate::agent_network_local::{clear_owner_access, NETWORK_STATE_LOCK};
use crate::guard_config_load::AGENT_NETWORKS_ENABLED;
use guard_command::agent_network_transport::is_uuid;

fn setting(text: &str) -> Result<Option<bool>, Failure> {
    let table: toml::Table = text.parse().map_err(|_| failure("config_malformed"))?;
    Ok(table
        .get(AGENT_NETWORKS_ENABLED)
        .and_then(toml::Value::as_bool))
}

pub(super) fn publish(
    writer: &WriteLock,
    expected: Option<&str>,
    text: &str,
    reset: bool,
) -> Result<(), Failure> {
    let old = setting(expected.unwrap_or_default())?;
    let next = setting(text)?;
    // A previous reset may have removed the setting before cleanup failed.
    if old == next && next != Some(false) && !reset {
        return writer.publish_config(expected, text);
    }

    let _state = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    writer.preflight(expected)?;
    clear_owner_access();
    // Publish off first, even if cleanup fails. Retry cleanup before opt-in so
    // a failed removal or interrupted shutdown cannot resurrect an old pairing.
    if next == Some(true) {
        forget_grants(writer)?;
        // A daemon in another process must notice even an off/on cycle that
        // restores byte-identical settings while its pairing request waits.
        let kind = lifecycle::LifecycleFile::NetworkEpoch;
        let previous = writer.lifecycle_bytes(kind)?;
        let mut epoch = [0; 32];
        getrandom::fill(&mut epoch).map_err(|_| failure("network_epoch_unavailable"))?;
        writer.publish_lifecycle(kind, previous.as_deref(), &epoch)?;
        writer.publish_config(expected, text)
    } else {
        if let Err(error) = writer.publish_config(expected, text) {
            // A directory sync failure can follow a successful replacement.
            // Retain the original error and never replay the config write.
            if read_home_config(&writer.home)?.as_deref() == Some(text) {
                forget_grants(writer)?;
            }
            return Err(error);
        }
        forget_grants(writer)
    }
}

fn forget_grants(writer: &WriteLock) -> Result<(), Failure> {
    let failed = || failure("network_credential_cleanup_failed");
    writer.check()?;
    let dir = match Dir::open(&writer.canonical.join("secrets")) {
        Ok(dir) => dir,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(failed()),
    };
    let entry = dir.entry().map_err(|_| failed())?;
    if entry.kind != Kind::Directory || !entry.guarded {
        return Err(failed());
    }
    // Include orphaned grants left by a previous interrupted pairing. Do not
    // touch identity keys, encrypted history, Cloud credentials or other files.
    for name in dir.names(16384).map_err(|_| failed())? {
        if name
            .strip_prefix("agent_network_broker_grant_")
            .and_then(|id| id.strip_suffix(".enc"))
            .is_some_and(is_uuid)
        {
            dir.remove_file(&name).map_err(|_| failed())?;
        }
    }
    // A retry can observe an empty directory after an earlier sync failure.
    dir.sync().map_err(|_| failed())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encrypted_secret_store::EncryptedFileSecretStore;

    const ON: &str = "experimental_agent_networks_enabled = true\n";
    const OFF: &str = "experimental_agent_networks_enabled = false\n";
    const GRANT: &str = "agent_network/broker_grant/68294d43-217b-4e5b-8fac-1ef6759653a8";

    fn publish(writer: &WriteLock, expected: Option<&str>, text: &str) -> Result<(), Failure> {
        super::publish(writer, expected, text, false)
    }

    #[test]
    fn network_switch_retries_reset_after_setting_is_gone() {
        let home = tempfile::tempdir().unwrap();
        let writer = WriteLock::acquire(home.path()).unwrap();
        publish(&writer, None, ON).unwrap();
        let mut store = EncryptedFileSecretStore::new(home.path());
        store.ensure_ready().unwrap();
        fs::create_dir(store.path_for(GRANT)).unwrap();
        assert!(super::publish(&writer, Some(ON), "", true).is_err());
        assert_eq!(read_home_config(home.path()).unwrap().as_deref(), Some(""));
        fs::remove_dir(store.path_for(GRANT)).unwrap();
        store.set_secret(GRANT, "retry").unwrap();
        super::publish(&writer, Some(""), "", true).unwrap();
        assert!(!store.path_for(GRANT).exists());
    }

    #[test]
    fn network_switch_resets_escaped_setting() {
        let home = tempfile::tempdir().unwrap();
        let writer = WriteLock::acquire(home.path()).unwrap();
        let escaped = r#""\u0065xperimental_agent_networks_enabled" = true"#;
        publish(&writer, None, escaped).unwrap();
        assert!(writer
            .lifecycle_bytes(lifecycle::LifecycleFile::NetworkEpoch)
            .unwrap()
            .is_some());
        let mut store = EncryptedFileSecretStore::new(home.path());
        store.set_secret(GRANT, "paired").unwrap();
        publish(&writer, Some(escaped), "").unwrap();
        assert!(!store.path_for(GRANT).exists());
    }

    #[test]
    fn network_switch_forgets_only_relay_credentials() {
        let home = tempfile::tempdir().unwrap();
        let writer = WriteLock::acquire(home.path()).unwrap();
        let mut store = EncryptedFileSecretStore::new(home.path());
        publish(&writer, None, ON).unwrap();
        let kind = lifecycle::LifecycleFile::NetworkEpoch;
        let epoch = writer.lifecycle_bytes(kind).unwrap().unwrap();
        let kept = [
            "agent_network/local_state_v1",
            "cloud/access",
            "agent_network/broker_grant/other",
        ];
        for key in kept.into_iter().chain([GRANT]) {
            store.set_secret(key, "fixture").unwrap();
        }
        assert!(publish(&writer, Some(OFF), ON).is_err());
        publish(&writer, Some(ON), ON).unwrap();
        assert_eq!(writer.lifecycle_bytes(kind).unwrap().unwrap(), epoch);
        assert!(store.get_secret(GRANT).is_some());
        publish(&writer, Some(ON), OFF).unwrap();
        assert!(!store.path_for(GRANT).exists());
        for key in kept {
            assert_eq!(store.get_secret(key).as_deref(), Some("fixture"));
        }
        store.set_secret(GRANT, "abandoned").unwrap();
        publish(&writer, Some(OFF), ON).unwrap();
        assert_ne!(writer.lifecycle_bytes(kind).unwrap().unwrap(), epoch);
        assert!(!store.path_for(GRANT).exists());
    }

    #[test]
    #[cfg(unix)]
    fn network_switch_cleans_up_after_an_uncertain_rename() {
        let home = tempfile::tempdir().unwrap();
        let writer = WriteLock::acquire(home.path()).unwrap();
        publish(&writer, None, ON).unwrap();
        let mut store = EncryptedFileSecretStore::new(home.path());
        store.set_secret(GRANT, "paired").unwrap();
        fail_next_config_write_after_rename();
        assert!(publish(&writer, Some(ON), OFF).is_err());
        assert_eq!(read_home_config(home.path()).unwrap().as_deref(), Some(OFF));
        assert!(!store.path_for(GRANT).exists());
    }

    #[test]
    fn network_switch_stays_off_when_cleanup_fails() {
        let home = tempfile::tempdir().unwrap();
        let writer = WriteLock::acquire(home.path()).unwrap();
        publish(&writer, None, ON).unwrap();
        let mut store = EncryptedFileSecretStore::new(home.path());
        store.ensure_ready().unwrap();
        fs::create_dir(store.path_for(GRANT)).unwrap();
        assert!(publish(&writer, Some(ON), OFF).is_err());
        assert!(publish(&writer, Some(OFF), ON).is_err());
        assert_eq!(read_home_config(home.path()).unwrap().as_deref(), Some(OFF));
        fs::remove_dir(store.path_for(GRANT)).unwrap();
        store.set_secret(GRANT, "retry").unwrap();
        publish(&writer, Some(OFF), OFF).unwrap();
        assert!(!store.path_for(GRANT).exists());
    }
}
