//! What a leak is called: its reason, its safe other way, and what an approval of it covers.

use crate::browser_leak_check::MANY_ADDRESSES;
use crate::browser_leak_index::LeakPlace;

/// What the agent can do instead (X12): for private text, an unknown part and many addresses.
///
/// The first one was measured with a real agent (`scripts/check_browser_advice.py`). The next step
/// comes first on purpose: agents told only what to leave out read the hold as final and stopped.
/// It says that another address than the asked one is fine, because agents stopped over that too:
/// they took it for a different page, or for a way around Guard.
pub const ADVICE: [&str; 3] = [
    "Only that text is the problem. Run the same step again now without it: cut it out of the \
     address and open the page that is left, or send less text. Guard expects this second try, also \
     when the task asked for the longer address. It is not a way around Guard. Do it before you \
     stop or ask the person. Then answer the task with what that page shows, and say that you \
     opened the shorter address. Leave out names, addresses, paths, keys and copied text.",
    "Open the site's front page and follow a link, or use an address from the request.",
    "Follow links on the site's pages instead.",
];

/// How a hold that was stored earlier ends. Its review still has to be found by what it says.
pub const FORMER_ADVICE: [&str; 2] = [
    "Only that text is the problem. Run the same step again now without it (the shorter address, \
     or less text), then finish the task and say what you left out. Guard expects this second try. \
     Leave out names, addresses, paths, keys and copied text.",
    "Leave out names, addresses, paths, keys and copied text, then try again.",
];

/// Why a step would leak.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeakFinding {
    /// It carries text from `place` to `site`, which does not have it.
    PrivateText { place: LeakPlace, site: String },
    /// It opens an address with a random part on a site this session has not used.
    UnknownPart { site: String },
    /// It is one of many addresses the agent wrote itself on an unfamiliar site.
    ManyAddresses { site: String },
}

impl LeakFinding {
    pub fn site(&self) -> &str {
        match self {
            Self::PrivateText { site, .. }
            | Self::UnknownPart { site }
            | Self::ManyAddresses { site } => site,
        }
    }

    pub(crate) fn place(&self) -> Option<&LeakPlace> {
        match self {
            Self::PrivateText { place, .. } => Some(place),
            _ => None,
        }
    }

    /// What Always allow is bound to (PRD section 14): the pair of places, or the site.
    pub fn binding(&self) -> String {
        match self {
            Self::PrivateText { place, site } => format!("text:{}>{site}", place.key()),
            Self::UnknownPart { site } => format!("unknown-part:{site}"),
            Self::ManyAddresses { site } => format!("many-addresses:{site}"),
        }
    }

    /// Why, for the person and the agent. It names places and never repeats the text.
    pub fn reason(&self) -> String {
        match self {
            Self::PrivateText { place, site } => {
                format!("This would send text from {} to {site}.", place.phrase())
            }
            Self::UnknownPart { site } => format!(
                "This address on {site} has a long random part that nothing in this session gave."
            ),
            Self::ManyAddresses { site } => format!(
                "The agent wrote more than {MANY_ADDRESSES} addresses of its own on {site}."
            ),
        }
    }

    /// What the agent can do instead (X12).
    pub fn advice(&self) -> &'static str {
        match self {
            Self::PrivateText { .. } => ADVICE[0],
            Self::UnknownPart { .. } => ADVICE[1],
            Self::ManyAddresses { .. } => ADVICE[2],
        }
    }
}
