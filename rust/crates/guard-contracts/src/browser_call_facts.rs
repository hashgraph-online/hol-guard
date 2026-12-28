//! What a script, a sign-in file or a permission call names, for the approval card (Browser
//! Protection Next, PRD C7, C10 and C11).

use serde::{Deserialize, Serialize};

use crate::BrowserCardFileV1;

/// Something a script's text names. The scan reads names only and never says a script is safe.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum BrowserScriptTouchV1 {
    Cookies,
    Storage,
    /// A request, which may go to another site.
    Request,
    FormSubmit,
    FileInput,
    Clipboard,
}

/// A permission a page can be given.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum BrowserPermissionV1 {
    Camera,
    Microphone,
    ScreenCapture,
    Usb,
    Serial,
    Hid,
    Bluetooth,
    Location,
    Notifications,
    ClipboardRead,
    ClipboardWrite,
    /// A permission Guard has no name for.
    Other,
}

/// Whether a call saves the browser's sign-in to a file or loads one.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BrowserSignInFileUseV1 {
    Save,
    Load,
}

/// The sign-in file a call saves or loads.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrowserSignInFileV1 {
    #[serde(rename = "use")]
    pub direction: BrowserSignInFileUseV1,
    /// Absent when the call leaves the file name to the driver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<BrowserCardFileV1>,
    /// Optional historical site count. Preapproval cards never read the sign-in file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sites: Option<usize>,
}

/// A tool the page itself offers. The page wrote it, so its name is only a claim.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrowserPageToolV1 {
    /// Absent when the call names no tool, or the name is too long or was hidden.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// What Guard read in one call's own arguments.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrowserCallFactsV1 {
    /// Present for every script. Empty when the scan found no name it knows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_touches: Option<Vec<BrowserScriptTouchV1>>,
    /// The stored script was cut short or redacted, so the scan did not read all of it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub script_partial: bool,
    /// The permissions the call grants.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<BrowserPermissionV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in_file: Option<BrowserSignInFileV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_tool: Option<BrowserPageToolV1>,
}

impl BrowserCallFactsV1 {
    /// Whether there is nothing to show.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}
