//! Unified browser action contract (version 2) and the native approval card projection.
//!
//! `BrowserActionV2` describes one browser action regardless of the route that carried it: an
//! MCP driver, a harness built-in tool, a command-line driver or a DevTools protocol frame.
//! `BrowserAutomationIntentV1` stays readable for stored approvals.

use serde::{Deserialize, Serialize};

use crate::{
    browser_session_sites_are_valid, BrowserIntentV1, BrowserPlaceV1, BrowserProfileModeV1,
    BrowserSecretKindV1, BrowserSensitiveSurfaceV1, BrowserStepKindV1, ProviderCapabilityV1,
    ProviderSignalStateV1, ProviderVerdictV1,
};

/// Schema version carried in [`BrowserActionV2::version`].
pub const BROWSER_ACTION_V2_VERSION: u32 = 2;
/// Largest accepted `operation` length, in bytes.
pub const BROWSER_ACTION_OPERATION_MAX_BYTES: usize = 128;
/// Largest element name preview, in characters. Display only, never part of a grant key.
pub const BROWSER_ELEMENT_NAME_PREVIEW_MAX_CHARS: usize = 80;
/// Longest display URL an action may carry.
pub const BROWSER_URL_REDACTED_MAX_CHARS: usize = 2_048;
/// The only query value a redacted URL may carry.
pub const BROWSER_URL_REDACTED_VALUE: &str = "[redacted]";

/// True for a lowercase hex SHA-256 digest, the only digest form these contracts carry.
pub fn sha256_hex_is_valid(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// True when a display URL holds no query values and no fragment.
///
/// The runtime builds the URL; this check makes the contract refuse one that skipped redaction.
pub fn browser_url_is_redacted(url: &str) -> bool {
    if url.chars().count() > BROWSER_URL_REDACTED_MAX_CHARS || url.contains('#') {
        return false;
    }
    // Userinfo in the authority (`scheme://name:secret@host`) is a credential redaction must strip.
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = after_scheme.split(['/', '?']).next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    let Some((_, query)) = url.split_once('?') else {
        return true;
    };
    query.split('&').all(|field| match field.split_once('=') {
        None => true,
        Some((_, value)) => {
            value.is_empty()
                || value == BROWSER_URL_REDACTED_VALUE
                || value.eq_ignore_ascii_case("%5Bredacted%5D")
        }
    })
}

/// The route a browser action arrived on.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum BrowserDriverKindV1 {
    Mcp,
    HarnessTool,
    Cli,
    Cdp,
}

/// How far Guard trusts the driver's own description of an action.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum BrowserDriverTrustClassV1 {
    /// Profile shipped with Guard and reviewed by maintainers.
    FirstParty,
    /// Community profile from `contributions/browser-drivers/`, enabled by the user.
    Contributed,
    /// No profile matched. Every operation classifies conservatively.
    Unprofiled,
}

/// The verb Guard decides on. Grants and cards key on this, never on a driver's tool name.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum BrowserVerbV1 {
    Navigate,
    Read,
    Click,
    Type,
    Key,
    Select,
    Scroll,
    Screenshot,
    Upload,
    Download,
    Evaluate,
    CookieRead,
    CookieWrite,
    StorageRead,
    StorageWrite,
    Intercept,
    Permission,
    TabControl,
    Attach,
    /// Installing, removing or changing a browser extension.
    ExtensionManage,
    /// Creating, switching or changing a browser profile.
    ProfileManage,
    /// Adding or using a virtual authenticator or passkey.
    AuthenticatorManage,
    /// Installing a web app or another app from the browser.
    AppInstall,
    /// Recording the screen, a video or a trace of the page.
    Record,
    /// Pretending to be another device, place or network.
    Emulate,
    /// Handing browser work to another agent or tool that may act on the page.
    Delegate,
    /// Handing a read-only task, such as extracting or observing, to another agent or tool.
    DelegateRead,
    Other,
}

/// Driver identity for one action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrowserDriverV2 {
    pub id: String,
    pub kind: BrowserDriverKindV1,
    pub identity_hash: Option<String>,
    pub trust_class: BrowserDriverTrustClassV1,
}

/// Session context. Holds a digest of the harness session reference, never the reference.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrowserSessionV2 {
    pub harness: String,
    pub session_ref_digest: Option<String>,
    pub profile_mode: BrowserProfileModeV1,
    /// Where the browser runs. Left out when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<BrowserPlaceV1>,
    /// Sites the person let this session read. See [`browser_session_sites_are_valid`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_sites: Vec<String>,
    /// Sites the person let this session act on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub act_sites: Vec<String>,
}

/// Where the action lands. `url_redacted` keeps query keys but no query values: every value is
/// [`BROWSER_URL_REDACTED_VALUE`] or empty, and there is no fragment. See [`browser_url_is_redacted`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrowserTargetV2 {
    pub origin: Option<String>,
    pub site_group: Option<String>,
    pub path_prefix: Option<String>,
    pub is_loopback: bool,
    pub is_guard_origin: bool,
    pub url_redacted: Option<String>,
    /// PRD B6: the class of an address that is not an ordinary web page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_class: Option<crate::BrowserAddressClassV1>,
    /// PRD B6: right-to-left controls or sign-in details found in the address and removed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub address_flags: Vec<crate::BrowserSiteAddressFlagV1>,
}

/// The page element an action touches, as the driver described it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrowserElementV1 {
    pub role: Option<String>,
    pub name_digest: Option<String>,
    /// At most [`BROWSER_ELEMENT_NAME_PREVIEW_MAX_CHARS`] characters. Display only.
    pub name_preview: Option<String>,
    pub is_password: bool,
    pub is_payment: bool,
    pub is_file_input: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum BrowserInputKindV1 {
    Text,
    Key,
    File,
    Script,
    /// A plain-language instruction handed to a tool that drives the browser on its own.
    Instruction,
}

/// How the card may preview input. Typed text is never stored; the card reads the live request.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum BrowserInputPreviewClassV1 {
    Plain,
    LooksLikeSecret,
    LooksLikePayment,
    Empty,
}

/// Shape of the input an action carries. Holds a digest and a length, never the content.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrowserInputV1 {
    pub kind: BrowserInputKindV1,
    pub length: u64,
    pub digest: Option<String>,
    pub preview_class: BrowserInputPreviewClassV1,
}

/// DevTools protocol detail when the action is a protocol command.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrowserCdpCommandV1 {
    pub domain: String,
    pub method: String,
    /// False when the method is not in the method table and was classified as `Other`.
    pub classified: bool,
}

/// One browser action, normalized from any route.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BrowserActionV2 {
    pub version: u32,
    pub driver: BrowserDriverV2,
    pub session: BrowserSessionV2,
    pub intent: BrowserIntentV1,
    /// The driver's own name for the operation, at most [`BROWSER_ACTION_OPERATION_MAX_BYTES`].
    pub operation: String,
    pub verb: BrowserVerbV1,
    pub target: BrowserTargetV2,
    pub element: Option<BrowserElementV1>,
    pub input: Option<BrowserInputV1>,
    pub sensitive_surface_flags: Vec<BrowserSensitiveSurfaceV1>,
    pub cdp: Option<BrowserCdpCommandV1>,
    pub volatile_fields_dropped: Vec<String>,
    /// The high-stakes step this action takes, when it takes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_kind: Option<BrowserStepKindV1>,
    /// The kind of secret this action moves, when it moves one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_kind: Option<BrowserSecretKindV1>,
}

/// Contract-level shape errors. Classification rules live in the runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserActionShapeErrorV1 {
    WrongVersion,
    OperationTooLong,
    ElementPreviewTooLong,
    CdpMissingForCdpDriver,
    UrlNotRedacted,
    DigestInvalid,
    SiteListInvalid,
}

impl BrowserActionShapeErrorV1 {
    pub const fn code(self) -> &'static str {
        match self {
            Self::WrongVersion => "browser_action_wrong_version",
            Self::OperationTooLong => "browser_action_operation_too_long",
            Self::ElementPreviewTooLong => "browser_action_element_preview_too_long",
            Self::CdpMissingForCdpDriver => "browser_action_cdp_missing",
            Self::UrlNotRedacted => "browser_action_url_not_redacted",
            Self::DigestInvalid => "browser_action_digest_invalid",
            Self::SiteListInvalid => "browser_action_site_list_invalid",
        }
    }
}

impl BrowserActionV2 {
    /// Checks the bounds this contract promises. Does not classify.
    pub fn validate_shape(&self) -> Result<(), BrowserActionShapeErrorV1> {
        if self.version != BROWSER_ACTION_V2_VERSION {
            return Err(BrowserActionShapeErrorV1::WrongVersion);
        }
        if self.operation.len() > BROWSER_ACTION_OPERATION_MAX_BYTES {
            return Err(BrowserActionShapeErrorV1::OperationTooLong);
        }
        let preview_chars = self
            .element
            .as_ref()
            .and_then(|element| element.name_preview.as_ref())
            .map_or(0, |preview| preview.chars().count());
        if preview_chars > BROWSER_ELEMENT_NAME_PREVIEW_MAX_CHARS {
            return Err(BrowserActionShapeErrorV1::ElementPreviewTooLong);
        }
        if self.driver.kind == BrowserDriverKindV1::Cdp && self.cdp.is_none() {
            return Err(BrowserActionShapeErrorV1::CdpMissingForCdpDriver);
        }
        if self
            .target
            .url_redacted
            .as_deref()
            .is_some_and(|url| !browser_url_is_redacted(url))
        {
            return Err(BrowserActionShapeErrorV1::UrlNotRedacted);
        }
        let digests = [
            self.session.session_ref_digest.as_deref(),
            self.element
                .as_ref()
                .and_then(|element| element.name_digest.as_deref()),
            self.input
                .as_ref()
                .and_then(|input| input.digest.as_deref()),
        ];
        if digests
            .into_iter()
            .flatten()
            .any(|digest| !sha256_hex_is_valid(digest))
        {
            return Err(BrowserActionShapeErrorV1::DigestInvalid);
        }
        if !browser_session_sites_are_valid(&self.session.read_sites)
            || !browser_session_sites_are_valid(&self.session.act_sites)
        {
            return Err(BrowserActionShapeErrorV1::SiteListInvalid);
        }
        Ok(())
    }
}

/// Plain-language browser line on the card, derived from the profile mode.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum BrowserCardProfileLineV1 {
    /// "Your own browser profile". Guard does not know whether it is signed in, so the line
    /// says only whose profile it is.
    Shared,
    /// "A separate automation profile"
    Dedicated,
    /// "A throwaway browser"
    Isolated,
    /// "A browser attached over remote debugging"
    RemoteDebugging,
    /// "A browser Guard could not identify"
    Unknown,
}

impl From<BrowserProfileModeV1> for BrowserCardProfileLineV1 {
    fn from(mode: BrowserProfileModeV1) -> Self {
        match mode {
            BrowserProfileModeV1::Shared => Self::Shared,
            BrowserProfileModeV1::Dedicated => Self::Dedicated,
            BrowserProfileModeV1::Isolated => Self::Isolated,
            BrowserProfileModeV1::RemoteDebugging => Self::RemoteDebugging,
            BrowserProfileModeV1::Unknown => Self::Unknown,
        }
    }
}

/// Site line on the card.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrowserCardSiteV1 {
    pub origin: Option<String>,
    pub first_visit_in_task: bool,
    pub left_granted_site: bool,
    /// The site's registrable domain (public suffix plus one label), the part of the host that
    /// names who owns it. Absent when it is the whole host, an IP address, or unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registrable_domain: Option<String>,
    /// Address facts to notice, in a fixed order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub address_flags: Vec<crate::BrowserSiteAddressFlagV1>,
    /// PRD B5: the known site this one imitates ("Looks like <site>, but is a different site").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub looks_like: Option<String>,
    /// PRD B6: the class of an address that is not an ordinary web page, named on its own line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_class: Option<crate::BrowserAddressClassV1>,
    /// PRD B6: the page address with query values redacted and direction controls removed, when
    /// it says more than the origin. The card shows the path and keeps the query behind
    /// "Show full address".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

/// "What exactly" block. Input preview comes from the live pending request only.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrowserCardDetailV1 {
    pub element_preview: Option<String>,
    pub input_kind: Option<BrowserInputKindV1>,
    pub input_length: Option<u64>,
    pub input_masked: bool,
    /// The files an upload sends, in the order the call names them, at most
    /// [`BROWSER_CARD_MAX_FILES`] (BPN-T064).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<BrowserCardFileV1>,
    /// Files past the listed ones.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub more_files: usize,
    /// Files past the listed ones that are strict.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub more_strict_files: usize,
    /// What a script, a sign-in file or a permission call names (PRD C7, C10, C11).
    #[serde(default, skip_serializing_if = "crate::BrowserCallFactsV1::is_empty")]
    pub facts: crate::BrowserCallFactsV1,
}

/// The most files an upload card lists.
pub const BROWSER_CARD_MAX_FILES: usize = 8;

/// One file an upload sends.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrowserCardFileV1 {
    /// Workspace-relative for a file in the workspace, else the path with the home folder as `~`.
    pub name: String,
    /// Bytes, when the file exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Why the file is strict, when it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict: Option<BrowserUploadStrictV1>,
}

/// Why an uploaded file is strict (PRD C6).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BrowserUploadStrictV1 {
    /// Environment files, keys, credential stores, browser profile folders, Guard's own folder.
    SecretShaped,
    /// Outside the workspace the agent works in.
    OutsideWorkspace,
}

/// A durable or scoped choice offered under "More choices".
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum BrowserCardChoiceV1 {
    AllowOnce,
    AlwaysAllow,
    Deny,
    SiteGrant,
    SessionSiteGrant,
    AlwaysAllowVerbOnSite,
    BlockOnSite,
}

/// What the native card projection needs beyond the action itself. Typed text is never part of
/// it: the card shows only the input kind, its length and whether it is masked.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BrowserCardRequestV1 {
    pub action: BrowserActionV2,
    /// Display name of the agent that asked, such as "Claude Code".
    pub agent: String,
    #[serde(default)]
    pub first_visit_in_task: bool,
    #[serde(default)]
    pub left_granted_site: bool,
    /// The granted site this one imitates, when the relay compared them (PRD B5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lookalike_of: Option<String>,
    /// Names of the saved secrets the call types. Never their values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub saved_secrets: Vec<String>,
    /// Guard has no earlier approval for this kind of secret on this site.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub first_secret_here: bool,
    /// What the call's own arguments name.
    #[serde(default, skip_serializing_if = "crate::BrowserCallFactsV1::is_empty")]
    pub facts: crate::BrowserCallFactsV1,
    /// Rows already projected from fresh or expected provider signals. Empty when no provider is
    /// connected.
    #[serde(default)]
    pub provider_findings: Vec<BrowserCardProviderFindingV1>,
}

/// Most reason labels one provider finding row shows.
pub const BROWSER_CARD_MAX_REASON_LABELS: usize = 3;

/// One provider finding on a browser card (PRD 6.8). Every text field comes from the compiled
/// manifest; nothing the provider sent reaches the card as text.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrowserCardProviderFindingV1 {
    pub provider_id: String,
    /// The manifest's display name.
    pub provider_name: String,
    pub capability: ProviderCapabilityV1,
    pub verdict: ProviderVerdictV1,
    pub state: ProviderSignalStateV1,
    /// Manifest labels for the signal's declared reason codes, at most
    /// [`BROWSER_CARD_MAX_REASON_LABELS`].
    pub reason_labels: Vec<String>,
    /// When the provider answered. The card shows the age, never a provider timestamp.
    pub observed_at_ms: u64,
    /// The discovery feed marks the listing as paid. Shown as "Sponsor" beside the name.
    #[serde(default)]
    pub sponsored: bool,
    /// The maintainer-set `publisher.verified` of the provider's compiled manifest. Among rows with
    /// the same verdict a verified publisher is listed first (PRD 6.12).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub publisher_verified: bool,
    /// Reasons on this row the person may stop being asked about (BP-T177): the person allowed
    /// three reviews for the same provider and reason in seven days. Empty on every other row.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quiet_offers: Vec<BrowserCardQuietOfferV1>,
}

/// One "Stop asking for this reason" offer on a provider row. The label comes from the compiled
/// manifest, like the row's reason labels.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrowserCardQuietOfferV1 {
    pub reason_code: String,
    pub reason_label: String,
}

/// Native card projection every approval surface renders.
///
/// `choices` always contains `AllowOnce`, `AlwaysAllow` and `Deny` (approval invariant).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BrowserCardV1 {
    pub headline: String,
    pub verb: BrowserVerbV1,
    pub site: BrowserCardSiteV1,
    pub profile_line: BrowserCardProfileLineV1,
    pub detail: BrowserCardDetailV1,
    pub risk_chips: Vec<BrowserSensitiveSurfaceV1>,
    /// Provider finding rows, after Guard's own facts. They never reorder or restyle those. At most
    /// [`PROVIDER_CARD_MAX_ROWS`](crate::PROVIDER_CARD_MAX_ROWS), strongest verdict first.
    pub provider_findings: Vec<BrowserCardProviderFindingV1>,
    /// Provider rows left off the card, shown as "N more" (BP-T178).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub more_provider_findings: usize,
    pub choices: Vec<BrowserCardChoiceV1>,
    /// Coalesced steps when the card covers a burst. Empty for a single action.
    pub steps: Vec<String>,
    /// The high-stakes step this card asks about (PRD B3). Left out for a routine step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<crate::BrowserCardStepV1>,
    /// The secret this card asks about (PRD B4). Left out when the step moves none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<crate::BrowserCardSecretV1>,
    /// What happens if the person allows the step, and what Guard still checks later (PRD B8).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub if_you_allow: String,
    /// The Always allow button, naming what the saved answer covers (PRD B8).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub always_allow_label: String,
    /// "You asked: ..." with the person's last request, masked and shortened (PRD B7). Left out
    /// when the agent tool passes Guard no request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_request: Option<String>,
    /// The agent's setup turns off the browser's own permission prompt (PRD C14).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skips_browser_prompt: bool,
    /// Who runs the browser, when it does not run on this computer (PRD D4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runs_at: Option<String>,
    /// What Guard cannot see about a step that names no page (PRD D3), in plain words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_unseen: Option<String>,
}

impl BrowserCardV1 {
    /// True when the card keeps both required approval choices and a visible deny.
    pub fn keeps_approval_invariant(&self) -> bool {
        [
            BrowserCardChoiceV1::AllowOnce,
            BrowserCardChoiceV1::AlwaysAllow,
            BrowserCardChoiceV1::Deny,
        ]
        .iter()
        .all(|required| self.choices.contains(required))
    }
}

fn is_zero(count: &usize) -> bool {
    *count == 0
}
