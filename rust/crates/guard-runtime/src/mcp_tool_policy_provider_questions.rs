//! The questions the provider floor asks on one browser call.
//!
//! Every call on a public origin asks `browser.origin-reputation` about that origin. A call the
//! protocol relay places on the main document of that origin also carries the document's script
//! hashes (BP-T086, PRD 6.3), and asks `browser.script-integrity` about that script set, of the
//! connected providers whose manifest takes the page's own inventory (`page.script_hashes`). The
//! answer is cached under the set's subject (`provider_script_set`), so a page that loads other
//! scripts is another question.
//!
//! Both questions only tighten, as every provider answer does.

use std::time::Instant;

use guard_command::provider_integration_compile::CompiledProviderIntegrationV1;
use guard_contracts::{ProviderCapabilityV1, ProviderShareableFactV1};
use rusqlite::Connection;

use super::{with_store_wait, Floor};
use crate::browser_page_scope::web_page_origin;
use crate::mcp_tool_policy_flow::Ctx;
use crate::provider_integration_decide::DecideProvider;
use crate::provider_integration_queue::request_script_lookup;
use crate::provider_integration_routes::origin_subject;
use crate::provider_script_set::{script_set, ScriptSet};

/// One provider question on a call: what is asked, about which subject, and how a raised
/// decision reads.
pub(crate) struct Question<'a> {
    pub(crate) capability: ProviderCapabilityV1,
    pub(crate) subject_digest: &'a str,
    pub(crate) words: &'static Words,
}

/// The card summaries for one kind of question.
pub(crate) struct Words {
    pub(crate) block: &'static str,
    pub(crate) review: &'static str,
    pub(crate) fresh_check: &'static str,
}

pub(crate) const SITE_WORDS: Words = Words {
    block: "A connected security provider reports this site as dangerous, and its blocks are \
            enforced.",
    review: "A connected security provider flagged this site. Review it before the agent opens it.",
    fresh_check: "A security provider set to require a fresh check has no current answer for this \
                  site. Review it before the agent opens it.",
};

const SCRIPT_WORDS: Words = Words {
    block: "A connected security provider reports scripts on this page as dangerous, and its \
            blocks are enforced.",
    review: "A connected security provider flagged scripts on this page. Review it before the \
             agent acts on it.",
    fresh_check: "A security provider set to require a fresh check has no current answer for the \
                  scripts on this page. Review it before the agent acts on it.",
};

/// The script hashes of the page the call acts on, when that page is on `origin`. Any other call
/// has none.
pub(super) fn page_scripts<'c>(ctx: &'c Ctx<'_>, origin: &str) -> &'c [String] {
    let same_origin = ctx
        .page_url
        .and_then(web_page_origin)
        .and_then(|page| origin_subject(&page))
        .zip(origin_subject(origin))
        .is_some_and(|((page, _), (target, _))| page == target);
    if same_origin {
        ctx.page_script_hashes
    } else {
        &[]
    }
}

/// Whether a provider takes the page's own inventory for a script question.
fn takes_inventory(provider: &CompiledProviderIntegrationV1) -> bool {
    provider.capabilities.iter().any(|capability| {
        capability.capability == ProviderCapabilityV1::ScriptIntegrity
            && capability
                .shares
                .contains(&ProviderShareableFactV1::PageScriptHashes)
    })
}

/// The script set the call asks about, or `None` when it carries none, the set may not be shared,
/// or no shipped provider takes an inventory.
pub(super) fn script_set_of(input: &Floor<'_>) -> Option<ScriptSet> {
    if input.scripts.is_empty() || !input.providers.iter().any(takes_inventory) {
        return None;
    }
    script_set(input.origin, input.scripts)
}

/// The connected providers that answer a script question.
pub(super) fn answering<'a>(
    providers: &'a [CompiledProviderIntegrationV1],
    connected: &[DecideProvider<'a>],
) -> Vec<DecideProvider<'a>> {
    connected
        .iter()
        .filter(|provider| {
            providers
                .iter()
                .any(|shipped| shipped.id == provider.provider_id && takes_inventory(shipped))
        })
        .copied()
        .collect()
}

/// The script question for `set`.
pub(super) fn scripts(set: &ScriptSet) -> Question<'_> {
    Question {
        capability: ProviderCapabilityV1::ScriptIntegrity,
        subject_digest: &set.subject.digest,
        words: &SCRIPT_WORDS,
    }
}

/// Queues a script lookup for each provider in `missing`, waiting for the store no later than
/// `deadline` across all of them, as the origin lookups do.
pub(super) fn queue_lookups(
    connection: &Connection,
    missing: &[String],
    set: &ScriptSet,
    now_ms: u64,
    deadline: Instant,
) {
    if missing.is_empty() {
        return;
    }
    with_store_wait(connection, || {
        for provider_id in missing {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || connection.busy_timeout(remaining).is_err() {
                break;
            }
            let _ =
                request_script_lookup(connection, provider_id, &set.origin, &set.hashes, now_ms);
        }
    });
}
