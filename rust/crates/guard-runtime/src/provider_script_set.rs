//! BP-T086: the subject a `browser.script-integrity` answer is cached under (PRD 6.3).
//!
//! The protocol relay reports the sha256 hashes of the scripts the page's main document ran
//! (`page.script_hashes`). A provider answers for that set on that origin, so the answer is cached
//! under a `script_set` subject: the digest of the canonical origin and the sorted, de-duplicated
//! hashes. One set on one origin always has one digest, and the cache holds the digest only.
//!
//! A set is shared only with a public origin (`origin_subject`), and only when every value is a
//! sha256 digest and there are between one and [`MAX_SCRIPT_HASHES`] of them. Anything else is not
//! a set Guard asks about.

use guard_contracts::{sha256_hex_is_valid, ProviderSubjectKindV1, ProviderSubjectV1};
use sha2::{Digest, Sha256};

use crate::provider_integration_routes::origin_subject;

/// The most hashes one set may carry, as the relay keeps per document (PRD 6.3).
pub const MAX_SCRIPT_HASHES: usize = 256;

/// The domain tag that keeps a script-set digest apart from every other subject digest.
const DOMAIN: &str = "hol-guard.provider.script-set.v1";

/// A script set ready to share: the canonical public origin, the canonical hashes and the subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptSet {
    pub origin: String,
    pub hashes: Vec<String>,
    pub subject: ProviderSubjectV1,
}

/// The script set for `hashes` on `origin`, or `None` when it may not be shared. Hashes are
/// lowercased, sorted and de-duplicated before the digest is taken.
pub fn script_set(origin: &str, hashes: &[String]) -> Option<ScriptSet> {
    let (origin, _) = origin_subject(origin)?;
    let mut canonical: Vec<String> = hashes
        .iter()
        .map(|hash| hash.to_ascii_lowercase())
        .collect();
    canonical.sort();
    canonical.dedup();
    let valid = !canonical.is_empty()
        && canonical.len() <= MAX_SCRIPT_HASHES
        && canonical.iter().all(|hash| sha256_hex_is_valid(hash));
    if !valid {
        return None;
    }
    let mut digest = Sha256::new();
    digest.update(DOMAIN.as_bytes());
    digest.update(b"\n");
    digest.update(origin.as_bytes());
    for hash in &canonical {
        digest.update(b"\n");
        digest.update(hash.as_bytes());
    }
    let digest = digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Some(ScriptSet {
        origin,
        hashes: canonical,
        subject: ProviderSubjectV1 {
            kind: ProviderSubjectKindV1::ScriptSet,
            digest,
        },
    })
}

#[cfg(test)]
#[path = "provider_script_set_tests.rs"]
mod tests;
