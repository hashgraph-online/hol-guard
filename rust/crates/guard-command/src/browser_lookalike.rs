//! Look-alike sites (PRD B5, BPN-T046).
//!
//! A host looks like a known site when it has a different owner but its name folds to the same
//! letters (`paypa1.com`, a Cyrillic `а` in `amazon.com`), sits one edit away from a long name
//! (`githbu.com`), or carries the known name in front of another owner (`paypal.com.other.test`).
//! Known sites are a short bundled list of high-value sites plus, where the caller has one, the
//! site a grant covered. Nothing here looks anything up on the network.
//!
//! A match only adds the `browser_lookalike_site` category, which no grant covers, so a match
//! can turn a quiet read into a card and never allows anything.

/// The risk category a look-alike or mixed-script destination adds.
pub const LOOKALIKE_CATEGORY: &str = "browser_lookalike_site";

/// The artifact metadata key holding the site a grant last covered in the session. The protocol
/// and MCP relays know it; a destination imitating it adds [`LOOKALIKE_CATEGORY`] as a bundled
/// match does.
pub const GRANTED_SITE_KEY: &str = "browser_granted_site";

/// High-value sites people sign in to, by registrable domain.
const KNOWN_SITES: &[&str] = &[
    "amazon.com",
    "anthropic.com",
    "apple.com",
    "bankofamerica.com",
    "binance.com",
    "chase.com",
    "cloudflare.com",
    "coinbase.com",
    "docker.com",
    "dropbox.com",
    "facebook.com",
    "github.com",
    "gitlab.com",
    "gmail.com",
    "google.com",
    "icloud.com",
    "instagram.com",
    "linkedin.com",
    "microsoft.com",
    "npmjs.com",
    "okta.com",
    "openai.com",
    "outlook.com",
    "paypal.com",
    "pypi.org",
    "salesforce.com",
    "slack.com",
    "stripe.com",
    "wellsfargo.com",
    "youtube.com",
];

/// Names shorter than this are compared by the confusable fold only: one edit turns too many
/// ordinary short names into each other ("slack" and "stack").
const MIN_EDIT_LABEL: usize = 6;

/// One changed letter is a typo only in longer names: "stripe" and "strike", or "docker" and
/// "docket", are different real sites.
const MIN_SUBSTITUTION_LABEL: usize = 8;

/// Letters from other scripts, and accented Latin letters, that read as one ASCII letter.
const CONFUSABLES: &[(&str, char)] = &[
    ("àáâãäåāăąаα", 'a'),
    ("çćčсϲ", 'c'),
    ("ďđԁ", 'd'),
    ("èéêëēėęěеёε", 'e'),
    ("ğģɡ", 'g'),
    ("һ", 'h'),
    ("ìíîïīįıіїι", 'i'),
    ("ј", 'j'),
    ("ķкκ", 'k'),
    ("ĺļľłӏ", 'l'),
    ("ñńņň", 'n'),
    ("òóôõöøōőоο", 'o'),
    ("рρ", 'p'),
    ("ԛ", 'q'),
    ("ŕř", 'r'),
    ("śşšѕ", 's'),
    ("ţťτ", 't'),
    ("ùúûüūůűųυ", 'u'),
    ("ν", 'v'),
    ("ԝω", 'w'),
    ("хχ", 'x'),
    ("ýÿу", 'y'),
    ("źżž", 'z'),
];

/// The known site `host` imitates, from the bundled list.
pub fn bundled_lookalike(host: &str) -> Option<&'static str> {
    let owner = crate::public_suffix::registrable_domain(host)?;
    if KNOWN_SITES.contains(&owner.as_str()) {
        return None;
    }
    KNOWN_SITES
        .iter()
        .copied()
        .find(|known| looks_like(host, known))
}

/// Whether `host` imitates `known` (a host or registrable domain) while another owner holds it.
pub fn looks_like(host: &str, known: &str) -> bool {
    let (host, known) = (host.to_ascii_lowercase(), known.to_ascii_lowercase());
    if host.parse::<std::net::IpAddr>().is_ok() || host.starts_with('[') {
        return false;
    }
    let (Some(owner), Some(known_owner)) = (
        crate::public_suffix::registrable_domain(&host),
        crate::public_suffix::registrable_domain(&known),
    ) else {
        return false;
    };
    if owner == known_owner {
        return false;
    }
    // The known name in front of another owner, at a label boundary: `paypal.com.other.test`,
    // `www.paypal.com.other.test`, and for a known `www.bank.test`, `bank.test.other.test`.
    let lead = host.strip_suffix(owner.as_str()).unwrap_or(&host);
    if format!(".{lead}").contains(&format!(".{known_owner}.")) {
        return true;
    }
    let (Some((label, suffix)), Some((known_label, known_suffix))) =
        (owner.split_once('.'), known_owner.split_once('.'))
    else {
        return false;
    };
    if suffix != known_suffix {
        return false;
    }
    let (folded, known_folded) = (fold(&unicode(label)), fold(&unicode(known_label)));
    if folded == known_folded {
        return true;
    }
    match one_edit(&folded, &known_folded) {
        Some(Edit::Substitution) => folded.len() >= MIN_SUBSTITUTION_LABEL,
        Some(_) => folded.len().min(known_folded.len()) >= MIN_EDIT_LABEL,
        None => false,
    }
}

/// The site `known_origin` names, by registrable domain, when `origin` imitates it under another
/// owner. The relay calls this with the site a grant covered (PRD B5).
pub fn origin_imitates(origin: &str, known_origin: &str) -> Option<String> {
    let host = crate::browser_card_site::origin_host(origin)?;
    let known = crate::browser_card_site::origin_host(known_origin)?;
    looks_like(&host, &known)
        .then(|| crate::public_suffix::registrable_domain(&known))
        .flatten()
}

/// Whether one label of `host` mixes Latin, Greek and Cyrillic letters.
pub fn mixed_script(host: &str) -> bool {
    unicode(host).split('.').any(|label| {
        let mut scripts = [false; 3];
        for ch in label.chars() {
            match ch {
                'a'..='z' | 'A'..='Z' | '\u{00C0}'..='\u{024F}' => scripts[0] = true,
                '\u{0370}'..='\u{03FF}' => scripts[1] = true,
                '\u{0400}'..='\u{052F}' => scripts[2] = true,
                _ => {}
            }
        }
        scripts.iter().filter(|seen| **seen).count() > 1
    })
}

/// Whether a call to `host` adds [`LOOKALIKE_CATEGORY`].
pub fn lookalike_risk(host: &str) -> bool {
    bundled_lookalike(host).is_some() || mixed_script(host)
}

/// Whether a call to `destination` adds [`LOOKALIKE_CATEGORY`], counting the site a grant last
/// covered (from `metadata`) as a known site.
pub fn destination_lookalike_risk(
    destination: &str,
    metadata: &serde_json::Map<String, serde_json::Value>,
) -> bool {
    let Some(host) = crate::browser_card_site::origin_host(destination) else {
        return false;
    };
    lookalike_risk(&host)
        || metadata
            .get(GRANTED_SITE_KEY)
            .and_then(serde_json::Value::as_str)
            .and_then(|granted| origin_imitates(destination, granted))
            .is_some()
}

fn unicode(name: &str) -> String {
    let (decoded, _) = idna::domain_to_unicode(name);
    decoded.to_lowercase()
}

/// `label` in the letters it reads as: confusables become ASCII, digits become the letters they
/// imitate, and `rn`, `vv` and `i` read as `m`, `w` and `l`.
fn fold(label: &str) -> String {
    let mut folded = String::with_capacity(label.len());
    for ch in label.chars() {
        let ch = CONFUSABLES
            .iter()
            .find(|(letters, _)| letters.contains(ch))
            .map_or(ch, |(_, ascii)| *ascii);
        folded.push(match ch {
            '0' => 'o',
            '1' | 'i' => 'l',
            '3' => 'e',
            '5' => 's',
            other => other,
        });
    }
    folded.replace("rn", "m").replace("vv", "w")
}

#[derive(Debug, PartialEq, Eq)]
enum Edit {
    Substitution,
    Swap,
    InsertOrDelete,
}

/// The single edit that turns `left` into `right`: one insertion, deletion, substitution or swap
/// of neighbouring letters. `None` for equal names or more than one edit.
fn one_edit(left: &str, right: &str) -> Option<Edit> {
    let (left, right): (Vec<char>, Vec<char>) = (left.chars().collect(), right.chars().collect());
    let (short, long) = if left.len() <= right.len() {
        (&left, &right)
    } else {
        (&right, &left)
    };
    if long.len() - short.len() > 1 {
        return None;
    }
    let prefix = short
        .iter()
        .zip(long.iter())
        .take_while(|(a, b)| a == b)
        .count();
    if short.len() != long.len() {
        return (short[prefix..] == long[prefix + 1..]).then_some(Edit::InsertOrDelete);
    }
    if prefix == short.len() {
        return None;
    }
    if short[prefix + 1..] == long[prefix + 1..] {
        return Some(Edit::Substitution);
    }
    let swapped = prefix + 1 < short.len()
        && short[prefix] == long[prefix + 1]
        && short[prefix + 1] == long[prefix]
        && short[prefix + 2..] == long[prefix + 2..];
    swapped.then_some(Edit::Swap)
}

#[cfg(test)]
#[path = "browser_lookalike_tests.rs"]
mod tests;
