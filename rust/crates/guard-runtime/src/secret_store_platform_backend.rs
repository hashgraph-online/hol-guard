//! Keychain reads never open a dialog that nobody is there to answer.
//!
//! On macOS a read of a locked login keychain, or of an item whose access list
//! does not name the calling binary, asks SecurityAgent to show a dialog and
//! holds one securityd thread until someone answers it. Guard's background
//! processes (the daemon, residents, hooks, relays and test runtimes) read
//! secure state many times a minute. With a locked keychain every read left
//! another dialog queued, and once securityd reached its thread limit every
//! keychain client on the Mac stalled, Guard included.
//!
//! Before its first keychain call a process therefore decides once whether a
//! person can answer a dialog: only when both standard input and standard error
//! are a terminal. Every other process turns keychain interaction off, so a
//! read that would need a dialog fails at once with
//! `native_approval_secure_state_unavailable`, which every caller already
//! treats as fail-closed. Nothing is allowed that was not allowed before; a
//! command a person runs in a terminal still gets the usual prompt.

/// Whether this process may let the keychain show a dialog.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) fn keychain_dialogs_allowed(stdin_is_terminal: bool, stderr_is_terminal: bool) -> bool {
    stdin_is_terminal && stderr_is_terminal
}

/// Turn keychain interaction off for the rest of this process unless a person
/// can answer a dialog. Decided once per process. A background process whose
/// interaction could not be turned off never reaches the keychain, so it fails
/// closed rather than risk a dialog.
#[cfg(target_os = "macos")]
fn settle_keychain_interaction() -> Result<(), String> {
    use std::io::IsTerminal;
    static KEYCHAIN_USABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let usable = *KEYCHAIN_USABLE.get_or_init(|| {
        if keychain_dialogs_allowed(
            std::io::stdin().is_terminal(),
            std::io::stderr().is_terminal(),
        ) {
            return true;
        }
        match security_framework::os::macos::keychain::SecKeychain::disable_user_interaction() {
            Ok(interaction_off) => {
                // The guard turns interaction back on when dropped; keep it
                // off until the process exits.
                std::mem::forget(interaction_off);
                true
            }
            Err(_) => false,
        }
    });
    if usable {
        Ok(())
    } else {
        Err("native_approval_secure_state_unavailable".to_owned())
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn read_platform_secret_with_service(
    service: &str,
    account: &str,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    use security_framework::passwords::generic_password;

    settle_keychain_interaction()?;
    let value = match generic_password(
        security_framework::passwords::PasswordOptions::new_generic_password(service, account),
    ) {
        Ok(value) => value,
        Err(error) if error.code() == -25300 => return Ok(None),
        Err(error) => return Err(map_keychain_error(error)),
    };
    let value =
        String::from_utf8(value).map_err(|_| "native_approval_secure_state_invalid".to_owned())?;
    if value.len() > max_bytes {
        return Err("native_approval_secure_state_invalid".to_owned());
    }
    Ok(Some(value))
}

#[cfg(target_os = "macos")]
pub(crate) fn read_platform_secret_with_service_trim(
    service: &str,
    account: &str,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    read_platform_secret_with_service(service, account, max_bytes)
        .map(|value| value.map(|value| value.trim().to_owned()))
}

#[cfg(target_os = "macos")]
pub(crate) fn write_platform_secret_with_service(
    service: &str,
    account: &str,
    value: &str,
    max_bytes: usize,
) -> Result<(), String> {
    use security_framework::passwords::set_generic_password;

    if value.len() > max_bytes {
        return Err("native_approval_secure_state_invalid".to_owned());
    }
    settle_keychain_interaction()?;
    set_generic_password(service, account, value.as_bytes()).map_err(map_keychain_error)
}

#[cfg(target_os = "macos")]
pub(crate) fn delete_platform_secret_with_service(
    service: &str,
    account: &str,
) -> Result<(), String> {
    use security_framework::passwords::delete_generic_password;

    settle_keychain_interaction()?;
    match delete_generic_password(service, account) {
        Ok(()) => Ok(()),
        Err(error) if error.code() == -25300 => Ok(()),
        Err(error) => Err(map_keychain_error(error)),
    }
}

#[cfg(target_os = "macos")]
fn map_keychain_error(_error: security_framework::base::Error) -> String {
    "native_approval_secure_state_unavailable".to_owned()
}

#[cfg(target_os = "linux")]
const SECRET_TOOL_MAX_VALUE_BYTES: usize = 64 * 1024;

#[cfg(target_os = "linux")]
fn validate_secret_tool_value(value: &str, max_bytes: usize) -> Result<(), String> {
    if value.len() > max_bytes || value.len() >= SECRET_TOOL_MAX_VALUE_BYTES {
        Err(super::SECURE_STATE_INVALID.to_owned())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn read_platform_secret_with_service(
    service: &str,
    account: &str,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    let output = super::bounded_transport::run_helper(
        std::path::Path::new("/usr/bin/secret-tool"),
        &["lookup", "service", service, "account", account],
        None,
        max_bytes.saturating_add(1),
        super::bounded_transport::DEFAULT_TIMEOUT,
    )?;
    super::bounded_transport::classify_lookup_preserving_value(output, max_bytes)
}

#[cfg(target_os = "linux")]
pub(crate) fn read_platform_secret_with_service_trim(
    service: &str,
    account: &str,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    let output = super::bounded_transport::run_helper(
        std::path::Path::new("/usr/bin/secret-tool"),
        &["lookup", "service", service, "account", account],
        None,
        max_bytes.saturating_add(1),
        super::bounded_transport::DEFAULT_TIMEOUT,
    )?;
    super::bounded_transport::classify_lookup(output, max_bytes)
}

#[cfg(target_os = "linux")]
pub(crate) fn write_platform_secret_with_service(
    service: &str,
    account: &str,
    value: &str,
    max_bytes: usize,
) -> Result<(), String> {
    validate_secret_tool_value(value, max_bytes)?;
    let output = super::bounded_transport::run_helper(
        std::path::Path::new("/usr/bin/secret-tool"),
        &[
            "store",
            "--label",
            "HOL Guard native secret",
            "service",
            service,
            "account",
            account,
        ],
        Some(value.as_bytes()),
        max_bytes,
        super::bounded_transport::DEFAULT_TIMEOUT,
    )?;
    if output.status.success() && output.stdout.is_empty() && !output.stderr_seen {
        Ok(())
    } else {
        Err(super::SECURE_STATE_UNAVAILABLE.to_owned())
    }
}

#[cfg(test)]
mod dialog_tests {
    use super::keychain_dialogs_allowed;

    #[test]
    fn only_a_terminal_session_may_show_a_keychain_dialog() {
        assert!(keychain_dialogs_allowed(true, true));
        // Hooks get their payload on piped stdin.
        assert!(!keychain_dialogs_allowed(false, true));
        // Daemons, residents and relays have no terminal at all.
        assert!(!keychain_dialogs_allowed(false, false));
        // Output captured by an agent or a log file.
        assert!(!keychain_dialogs_allowed(true, false));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{validate_secret_tool_value, SECRET_TOOL_MAX_VALUE_BYTES};

    #[test]
    fn rejects_secret_tool_boundary_before_launch() {
        assert!(validate_secret_tool_value(
            &"x".repeat(SECRET_TOOL_MAX_VALUE_BYTES - 1),
            64 * 1024,
        )
        .is_ok());
        assert!(
            validate_secret_tool_value(&"x".repeat(SECRET_TOOL_MAX_VALUE_BYTES), 64 * 1024,)
                .is_err()
        );
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn delete_platform_secret_with_service(
    service: &str,
    account: &str,
) -> Result<(), String> {
    let output = super::bounded_transport::run_helper(
        std::path::Path::new("/usr/bin/secret-tool"),
        &["clear", "service", service, "account", account],
        None,
        1,
        super::bounded_transport::DEFAULT_TIMEOUT,
    )?;
    if (output.status.success() || output.status.code() == Some(1))
        && output.stdout.is_empty()
        && !output.stderr_seen
    {
        Ok(())
    } else {
        Err(super::SECURE_STATE_UNAVAILABLE.to_owned())
    }
}
