//! The signed HOL Guard page where a person confirms a browser driver
//! connection, and the exact reason when Guard cannot make one.
//!
//! The local service is found through the approval-center locator first. The
//! desktop app's service does not always publish that locator, so the
//! authenticated daemon state is the second route: the daemon must answer a
//! fresh identity challenge and report a current health check before its
//! address is used.

use std::path::Path;
use std::time::{Duration, Instant};

use crate::browser_driver_connect::{connect_page_path, Driver};
use crate::native_review_link::{signed_bound_page_url, RepairPage, BROWSER_CONNECT_SURFACE};

/// How long the daemon-state route may spend proving the local service.
const SERVICE_PROOF_BUDGET: Duration = Duration::from_secs(3);
/// The event name the identity challenge carries for this command.
const CHALLENGE_EVENT: &str = "BrowserConnect";

/// Why no confirmation link was made.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LinkGap {
    /// No live, verified HOL Guard service answers for this Guard home.
    NoService,
    /// The Guard home's signing key cannot be read by this user.
    NoSigningKey,
    /// The daemon state names a service, but it did not prove it is this
    /// Guard home's service.
    Unverified,
    /// The page address could not be signed.
    Unsigned,
}

impl LinkGap {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::NoService => "guard_service_not_found",
            Self::NoSigningKey => "guard_service_key_unreadable",
            Self::Unverified => "guard_service_unverified",
            Self::Unsigned => "confirm_link_unsigned",
        }
    }

    /// What happened and the next step, for the person reading the terminal.
    pub(crate) fn message(&self, guard_home: &Path) -> String {
        let home = guard_home.display();
        match self {
            Self::NoService => format!(
                "No running HOL Guard service was found for the Guard home {home}. Start it with \
                 {ensure}, or open the HOL Guard app, then run this command again. If the app \
                 uses a different Guard home, pass it with --guard-home.",
                ensure = recovery(guard_home, "ensure")
            ),
            Self::NoSigningKey => format!(
                "HOL Guard's signing key in {home} could not be read by this user. Run this \
                 command as the user who runs HOL Guard, or run {repair}.",
                repair = recovery(guard_home, "repair")
            ),
            Self::Unverified => format!(
                "A HOL Guard service is recorded for the Guard home {home}, but it did not prove \
                 it is that home's service, so no link was made. Run {ensure} or restart \
                 the HOL Guard app, then run this command again.",
                ensure = recovery(guard_home, "ensure")
            ),
            Self::Unsigned => "HOL Guard is running, but it could not sign the confirmation \
                               link. Update HOL Guard, then run this command again."
                .to_owned(),
        }
    }
}

/// `hol-guard daemon VERB` for this Guard home, in backticks and quoted for the shell the
/// person pastes it into, so the recovery acts on the home they selected.
fn recovery(guard_home: &Path, verb: &str) -> String {
    let home = guard_home.display().to_string();
    if cfg!(windows) {
        windows_recovery(&home, verb)
    } else {
        let command = crate::harness_shell_command::platform_command_line(&[
            "hol-guard".to_owned(),
            "daemon".to_owned(),
            verb.to_owned(),
            "--guard-home".to_owned(),
            home,
        ]);
        format!("`{command}`")
    }
}

/// The Windows form. Double quotes keep `&`, `|`, `<`, `>`, `^`, `(`, `)`
/// and spaces literal in both `cmd.exe` and PowerShell, and a Windows path
/// cannot hold `"`. PowerShell alone expands `$` and the backtick inside
/// double quotes, and the escape it needs would change the path in
/// `cmd.exe`, so such a home gets a PowerShell form of its own.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_recovery(home: &str, verb: &str) -> String {
    let command = format!("`hol-guard daemon {verb} --guard-home \"{home}\"`");
    if home.contains(['$', '`']) {
        let literal = home.replace('\'', "''");
        format!(
            "{command} in Command Prompt (`hol-guard daemon {verb} --guard-home '{literal}'` \
             in PowerShell)"
        )
    } else {
        command
    }
}

/// The signed confirmation page for `driver` and `harness`.
#[cfg(test)]
pub(crate) fn connect_link(
    guard_home: &Path,
    driver: &Driver,
    harness: &str,
) -> Result<String, LinkGap> {
    pinned_connect_link(guard_home, driver, harness, None)
}

/// [`connect_link`] for a page that pins `version` instead of the version
/// Guard ships with; the link's session can pin only that version.
pub(crate) fn pinned_connect_link(
    guard_home: &Path,
    driver: &Driver,
    harness: &str,
    version: Option<&str>,
) -> Result<String, LinkGap> {
    let daemon = local_service_url(guard_home)?;
    pinned_link_for_service(guard_home, &daemon, driver, harness, version)
}

/// The link through the approval-center locator alone, for prompt-time
/// guidance that must not wait on a daemon identity challenge.
pub(crate) fn locator_connect_link(
    guard_home: &Path,
    driver: &Driver,
    harness: &str,
) -> Option<String> {
    let daemon = crate::daemon_policy_authority::approval_center_daemon_url(guard_home)
        .filter(|url| !url.is_empty())?;
    link_for_service(guard_home, &daemon, driver, harness).ok()
}

/// Sign the page on the service at `daemon`.
pub(crate) fn link_for_service(
    guard_home: &Path,
    daemon: &str,
    driver: &Driver,
    harness: &str,
) -> Result<String, LinkGap> {
    pinned_link_for_service(guard_home, daemon, driver, harness, None)
}

fn pinned_link_for_service(
    guard_home: &Path,
    daemon: &str,
    driver: &Driver,
    harness: &str,
    version: Option<&str>,
) -> Result<String, LinkGap> {
    let token = crate::daemon_policy_authority::load_guard_daemon_auth_token(guard_home)
        .ok_or(LinkGap::NoSigningKey)?;
    let page = format!(
        "{}{}",
        daemon.trim_end_matches('/'),
        connect_page_path(driver, harness, version)
    );
    let now = crate::native_review_link::now_micros().ok_or(LinkGap::Unsigned)?;
    let load = || Some(token.clone());
    let mut bindings = vec![("driver", driver.id), ("harness", harness)];
    bindings.extend(version.map(|version| ("driver_version", version)));
    match signed_bound_page_url(&page, BROWSER_CONNECT_SURFACE, &bindings, load, now) {
        RepairPage::Signed(url) => Ok(url),
        RepairPage::Absent | RepairPage::Unreproducible => Err(LinkGap::Unsigned),
    }
}

/// The locator's service, else the service the authenticated daemon state
/// names once it has proven itself. The state's proof needs the signing key,
/// so an unreadable key is named before the proof instead of reading as a
/// missing service.
fn local_service_url(guard_home: &Path) -> Result<String, LinkGap> {
    if let Some(url) = crate::daemon_policy_authority::approval_center_daemon_url(guard_home)
        .filter(|url| !url.is_empty())
    {
        return Ok(url);
    }
    let state = guard_home.join("daemon-state.json");
    if !state.is_file() {
        return Err(LinkGap::NoService);
    }
    if crate::daemon_policy_authority::load_guard_daemon_auth_token(guard_home).is_none() {
        return Err(LinkGap::NoSigningKey);
    }
    let deadline = Instant::now() + SERVICE_PROOF_BUDGET;
    crate::claude_session_start_live::verified_daemon_url(&state, CHALLENGE_EVENT, deadline)
        .map_err(|_| LinkGap::Unverified)
}

#[cfg(all(test, unix))]
#[path = "browser_connect_link_tests.rs"]
mod tests;
