//! The plain words `hol-guard browser why` prints for each browser reason code (BPN-T030).
//!
//! Each code gets two lines: why Guard looked at the call, and the smallest grant or setup
//! change that would have kept that part quiet. A code with no quiet path says so instead of
//! inventing one. A test fails when the risk evaluator can return a browser code this table
//! does not explain, so a new code cannot ship without its text.

/// Why one reason code applied, and the smallest change that would have kept it quiet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WhyText {
    pub(crate) why: &'static str,
    pub(crate) quieter: &'static str,
}

const ROUTINE_QUIETER: &str = "Nothing to change for this part: under the default policy it does \
     not ask on its own. When the call asked, another reason listed here caused it, or a browser \
     tool policy you set to review did.";

const TEXTS: [(&str, WhyText); 18] = [
    (
        "browser_navigation",
        WhyText {
            why: "The call opens a page in the browser.",
            quieter: ROUTINE_QUIETER,
        },
    ),
    (
        "browser_inspection",
        WhyText {
            why: "The call reads a page: its text, a snapshot or a screenshot.",
            quieter: ROUTINE_QUIETER,
        },
    ),
    (
        "browser_interaction",
        WhyText {
            why: "The call clicks, types or otherwise changes a page.",
            quieter: "Choose Allow on this site on the next approval card for this site. The \
                 Browser area lists the sites you granted and can revoke them. A site grant \
                 never covers typing into a sensitive field.",
        },
    ),
    (
        "browser_transfer",
        WhyText {
            why: "The call uploads or downloads a file.",
            quieter:
                "For ordinary files, choose Always allow uploads on this site when the agent uses \
                 its own browser. Guard still reads every file. Other files and downloads are \
                 answered on their card.",
        },
    ),
    (
        "browser_privileged",
        WhyText {
            why: "The call runs script in the page or uses a privileged browser control.",
            quieter:
                "Let the agent read the page instead of running a script. A tool the page itself \
                 offers can be allowed for good on its site, in the agent's own browser. Answer \
                 the others on their card.",
        },
    ),
    (
        "browser_external_domain",
        WhyText {
            why: "The call opens an outside site, not a server on this computer.",
            quieter: "Nothing to change for this part: it is informational and never asks on \
                 its own.",
        },
    ),
    (
        "browser_shared_profile",
        WhyText {
            why: "The driver runs in a shared or remote-debugging browser profile, where your \
                 own sign-ins are live.",
            quieter: "Change the driver's own launch settings so it starts an isolated profile \
                 instead of attaching to your browser, or grant the site for this session from \
                 the approval card.",
        },
    ),
    (
        "browser_sensitive_surface",
        WhyText {
            why: "The call touches a password, payment, cookie, storage or similar sensitive \
                 part of the page.",
            quieter: "No grant covers a sensitive surface. Answer each one on its card.",
        },
    ),
    (
        "browser_high_stakes_step",
        WhyText {
            why: "The step pays, deletes, sends or publishes, signs in, grants another app \
                 access, changes a security setting or installs something. A site grant covers \
                 routine steps only.",
            quieter: "Choose Always allow on the card. It covers this kind of step on this site \
                 only.",
        },
    ),
    (
        "browser_lookalike_site",
        WhyText {
            why: "The site's name imitates a well-known site or the site you allowed: a swapped \
                 letter, a digit for a letter, a letter from another alphabet, or the known name \
                 in front of another owner's address.",
            quieter: "None. No grant covers a look-alike site. Check the address yourself and \
                 answer the card.",
        },
    ),
    (
        "browser_sign_in_state",
        WhyText {
            why: "The step saves the browser's sign-ins to a file, or loads them from one. A \
                 saved file signs in whoever holds it. A loaded file signs the browser in as \
                 whoever saved it.",
            quieter: "None. No grant covers a sign-in file. Choose Always allow on the card to \
                 keep this exact step.",
        },
    ),
    (
        "browser_device_permission",
        WhyText {
            why: "The step gives pages the camera, the microphone, screen capture, a USB, serial, \
                 input or Bluetooth device, or a permission Guard cannot name.",
            quieter: "None. No grant covers these permissions. Choose Always allow on the card to \
                 keep this exact step.",
        },
    ),
    (
        "browser_change",
        WhyText {
            why: "The step changes the browser itself, not one page: an extension, the profile, \
                 a passkey authenticator, certificate errors, the proxy, the download folder, \
                 a page's security rules or headers sent with every request.",
            quieter: "None. No grant covers a change to the browser. Choose Always allow on the \
                 card to keep this exact change.",
        },
    ),
    (
        "browser_local_after_public",
        WhyText {
            why: "The step opens an address on this computer or its local network after the \
                 session opened a page on the open web, which could have steered it there.",
            quieter: "None. No grant covers it. A session that only opens local pages is not \
                 asked.",
        },
    ),
    (
        "browser_typed_secret",
        WhyText {
            why: "The step types a password, a one-time code or payment details. A site grant \
                 covers routine typing only.",
            quieter: "Choose Always allow on the card, which covers this kind of secret on this \
                 site only, or save the password with `hol-guard browser secret add`.",
        },
    ),
    (
        "browser_cloud_metadata",
        WhyText {
            why: "The address is a cloud metadata service, which hands out this machine's cloud \
                 credentials.",
            quieter: "None. Guard asks every time. Check it yourself and answer the card.",
        },
    ),
    (
        "browser_special_address",
        WhyText {
            why: "The address is not an ordinary web page: a private file on this computer, a \
                 page held inside the address itself, or the browser's own settings, or it hid \
                 direction controls or sign-in details that Guard removed before showing it.",
            quieter: "None. No grant covers this address. Check it yourself and answer the card.",
        },
    ),
    (
        "browser_guard_origin",
        WhyText {
            why: "The call reaches Guard's own approval center, which only the person at this \
                 computer may use.",
            quieter: "None. Guard always blocks this; open the approval center yourself.",
        },
    ),
];

/// The text for one browser reason code, or `None` for a code this table does not know.
pub(crate) fn why_text(code: &str) -> Option<WhyText> {
    TEXTS
        .iter()
        .find(|(name, _)| *name == code)
        .map(|(_, text)| *text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_browser_reason_code_has_why_text() {
        // The bitset is full, so later categories are added by name (`mcp_tool_risk.rs`).
        let by_name = [
            guard_command::browser_step_kind::HIGH_STAKES_STEP_CATEGORY,
            guard_command::browser_secret_kind::TYPED_SECRET_CATEGORY,
            guard_command::browser_lookalike::LOOKALIKE_CATEGORY,
            guard_command::browser_address::SPECIAL_ADDRESS_CATEGORY,
            guard_command::browser_change::BROWSER_CHANGE_CATEGORY,
            guard_command::browser_sign_in_state::SIGN_IN_STATE_CATEGORY,
            guard_command::browser_permission::DEVICE_PERMISSION_CATEGORY,
            guard_command::browser_local_reach::LOCAL_AFTER_PUBLIC_CATEGORY,
            guard_command::browser_local_reach::CLOUD_METADATA_CATEGORY,
        ];
        let browser = guard_command::mcp_tool_risk::risk_category_names()
            .iter()
            .chain(by_name.iter())
            .filter(|name| name.starts_with("browser_"));
        let mut count = 0;
        for code in browser {
            let text = why_text(code).unwrap_or_else(|| panic!("no why text for {code}"));
            assert!(!text.why.is_empty() && !text.quieter.is_empty(), "{code}");
            count += 1;
        }
        assert_eq!(
            count,
            TEXTS.len(),
            "the table explains a code the evaluator never returns"
        );
    }

    #[test]
    fn an_unknown_code_has_no_text() {
        assert_eq!(why_text("filesystem_access"), None);
        assert_eq!(why_text("browser_made_up"), None);
    }
}
