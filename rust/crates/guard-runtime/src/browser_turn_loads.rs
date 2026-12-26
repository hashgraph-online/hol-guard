//! What the browser may load while the person has it (PRD E1).
//!
//! The person signs in like in any browser: their pages move to other sites and send forms. Guard
//! asks about none of it, files no review and keeps no address. Two things stay as they are. The
//! agent cannot use the turn to carry out private text it put into a page before, and a file is
//! not saved, because its question would have to wait for the person who is busy signing in.

use guard_browser_relay::page_gate::PageLoad;
use guard_command::browser_leak_address::is_local;

use crate::browser_fill_relay::shared as fills;
use crate::browser_read_sites::same_site;
use crate::mcp_relay_authority::RelayAuthority;

/// The hold reason for a file that arrives during the person's turn.
pub(crate) const NO_FILES: &str =
    "Guard saves no file while the person has the browser. Ask for it again afterwards";

/// Whether a page may load during the person's turn. `false` when its address would carry private
/// text away, or nothing could check that in time.
pub(crate) fn may_load<A: RelayAuthority>(authority: &mut A, load: &PageLoad) -> bool {
    let secret = fills().carried(&load.url, |site| same_site(site, &load.url));
    secret.is_none()
        && (is_local(&load.url) || authority.load_leaves(&load.url, load.redirected) == Some(false))
}
