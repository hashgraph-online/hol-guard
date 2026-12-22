//! Additions to the browser action contract for high-stakes steps and session site lists
//! (BPN-T032, PRD B1 and B3).
//!
//! Every field here is optional and left out when empty, so an action stored before these
//! fields existed still decodes. A reader older than these fields refuses an action that
//! carries one, which is the fail-closed direction the contract tolerance decision chose.

use serde::{Deserialize, Serialize};

/// The browser contract revision a runtime reports with each cloud sync, so the cloud never
/// sends a policy rule naming a verb the runtime cannot read (ADR 0026 section 3). Revision 1 is
/// the verb set before BPN-T032 and is what a runtime that reports nothing reads. Revision 2 adds
/// `extension_manage`, `profile_manage`, `authenticator_manage`, `app_install`, `record`,
/// `emulate` and `delegate`. Revision 3 adds `delegate_read`. Raise it with every new verb.
pub const BROWSER_CONTRACT_REVISION: u32 = 3;

/// Most sites one session list may hold.
pub const BROWSER_SESSION_SITE_LIST_MAX: usize = 64;
/// Longest site a session list may name, in bytes: a DNS name's limit.
pub const BROWSER_SESSION_SITE_MAX_BYTES: usize = 253;

/// A high-stakes step. A site grant covers routine steps on a site, never these; each gets its
/// own card, and its Always allow is bound to the step kind on that site (PRD P4).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum BrowserStepKindV1 {
    /// Paying for something or submitting payment details.
    Pay,
    /// Deleting something the person cannot get back from the page.
    Delete,
    /// Sending or publishing something others will see.
    Send,
    /// Signing in to a site.
    SignIn,
    /// Granting another app access to an account, such as a consent or device-code screen.
    GrantAccess,
    /// Changing a security setting, such as a password, second factor or recovery address.
    SecuritySetting,
    /// Installing an extension, app or other software.
    Install,
}

/// The high-stakes step a card asks about (BPN-T044).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrowserCardStepV1 {
    pub kind: BrowserStepKindV1,
    /// The name the agent gave the element, when it gave one. The agent writes it, so a surface
    /// shows it as the agent's description, never as what the page says. Display only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_named: Option<String>,
}

/// What kind of secret a step moves (PRD B4 and C8). An Always allow is bound to it.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum BrowserSecretKindV1 {
    /// A password, or a saved secret Guard types for the agent.
    Password,
    /// A code that works once, such as a text message or authenticator code.
    OneTimeCode,
    /// A card number, its security code or expiry, or a bank account number.
    Payment,
    /// Sign-in details inside an address, or the answer to an address-bar sign-in prompt.
    SignInDetails,
}

/// The secret a card asks about (PRD N4). It never holds the value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrowserCardSecretV1 {
    pub kind: BrowserSecretKindV1,
    /// Names of the saved secrets Guard types. Empty when the agent typed the text itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub saved: Vec<String>,
    /// "First time on this site": Guard has no earlier approval for this kind of secret on this site.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub first_here: bool,
}

/// Where the browser runs.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum BrowserPlaceV1 {
    /// A browser on this computer.
    ThisComputer,
    /// A browser a provider runs elsewhere.
    Provider,
}

/// True for a session site entry: a lowercase host name or site group, with no scheme, path,
/// port or user part. Each dot-separated label holds 1 to 63 bytes and neither starts nor ends
/// with a hyphen.
pub fn browser_session_site_is_valid(site: &str) -> bool {
    !site.is_empty()
        && site.len() <= BROWSER_SESSION_SITE_MAX_BYTES
        && site.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

/// True when a session site list is bounded, holds only valid entries and names each once.
pub fn browser_session_sites_are_valid(sites: &[String]) -> bool {
    sites.len() <= BROWSER_SESSION_SITE_LIST_MAX
        && sites.iter().all(|site| browser_session_site_is_valid(site))
        && sites
            .iter()
            .enumerate()
            .all(|(index, site)| !sites[..index].contains(site))
}

/// Something about a site's address the person should notice before approving.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum BrowserSiteAddressFlagV1 {
    /// A label is internationalized (`xn--`), so its letters can imitate another site's name.
    International,
    /// The address is a bare IP address, not a site name.
    IpAddress,
    /// The address is on a private, link-local or shared network, not the public internet.
    LocalNetwork,
    /// A label mixes letters of more than one script (Latin, Cyrillic, Greek), as a look-alike
    /// name does (PRD B5).
    MixedScript,
    /// The address held right-to-left or other direction-control characters, which can make
    /// one site's address read as another's. They are removed before the address is shown.
    RightToLeftOverride,
    /// The address carried sign-in details (`user:pass@` before the host). They are removed
    /// before the address is shown or stored.
    SignInDetails,
}

/// An address that is not an ordinary web page (PRD B6). Each class gets its own line on the
/// card; a web address has no class.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum BrowserAddressClassV1 {
    /// A file on this computer (`file:`).
    LocalFile,
    /// A page held inside the address itself (`data:`, `blob:`).
    InlineData,
    /// An address that runs script in the open page (`javascript:`).
    Script,
    /// A browser's own settings, extension or internal page (`chrome:`, `about:config`).
    BrowserSettings,
}
