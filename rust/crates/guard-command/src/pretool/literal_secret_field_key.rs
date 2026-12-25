//! Values written under a name that only labels a field.
//!
//! Front-end code and data files write `key: "workflow"` and
//! `` key: `length-${length.from}` `` all the time. The letter screens in
//! `literal_secret_value` misread some of that: a few ordinary words hold four
//! consonants in a row, and joining a word to the names inside `${…}` makes
//! runs neither of them has.
//!
//! Two things are taken out of such a value before it is judged, and neither
//! can be a stored credential:
//!
//! - a `${name.field}` reference, whose text is only a name. One whose name
//!   itself looks generated stays in;
//! - a whole part that is one of the listed English words.
//!
//! What is left is held to the same screen as any other value. Only a bare
//! `key`, or one behind a word from the short list in `FIELD_KEY`, counts as
//! a label. `apiKey`, `secretKey`, `password` and every other credential name
//! are judged on the whole value, a listed word included.

use std::sync::LazyLock;

use regex::Regex;

use super::value;

fn pattern(source: &str) -> Regex {
    Regex::new(source).expect("field key pattern compiles")
}

macro_rules! patterns {
    ($($name:ident = $source:expr;)*) => {
        $(static $name: LazyLock<Regex> = LazyLock::new(|| pattern($source));)*
    };
}

patterns! {
    FIELD_KEY = r"(?i)^(?:(?:cache|column|data|field|filter|group|index|item|label|menu|option|order|query|react|row|section|sort|storage|tab)[._-]?)*key$";
    REFERENCE = r"\$\{(?P<n>[A-Za-z_][A-Za-z0-9_]*(?:\??\.[A-Za-z_][A-Za-z0-9_]*)*)\}";
    PART = r"[A-Za-z0-9]+";
}

/// Shorter names cannot hold a generated key.
const GENERATED_NAME: usize = 12;

/// Common English words `value::looks_random` takes for random letters, in
/// order. Being listed is an exact match, so no generated value passes by it.
const WORDS: [&str; 135] = [
    "armchair",
    "armchairs",
    "backdrop",
    "backdrops",
    "backflow",
    "birthday",
    "birthdays",
    "bootstrap",
    "breakthrough",
    "bullwhip",
    "cashflow",
    "childproof",
    "clutch",
    "corkscrew",
    "crutch",
    "dishcloth",
    "downdraft",
    "drafts",
    "draughts",
    "dustproof",
    "earthquake",
    "earthwork",
    "eggplant",
    "eggshell",
    "eightfold",
    "eighth",
    "eighths",
    "excerpts",
    "filmstrip",
    "flights",
    "fright",
    "frightful",
    "gangplank",
    "goldsmith",
    "growth",
    "handcraft",
    "healthz",
    "heights",
    "highlights",
    "hitchhike",
    "insights",
    "jackknife",
    "knight",
    "knights",
    "latchkey",
    "length",
    "lengths",
    "lightbox",
    "lightbulb",
    "lightning",
    "lightweight",
    "lightwood",
    "matchbox",
    "matchday",
    "mothproof",
    "nightcap",
    "nightclub",
    "nightfall",
    "nightgown",
    "nightlife",
    "nights",
    "nightshift",
    "nightwear",
    "obstruct",
    "offscreen",
    "offshoot",
    "offshore",
    "offspring",
    "outstrip",
    "pitchfork",
    "rhythm",
    "rhythms",
    "rickshaw",
    "rightful",
    "rightmost",
    "rightward",
    "roughshod",
    "rustproof",
    "searchbox",
    "setscrew",
    "shrewd",
    "sightseeing",
    "sketchbook",
    "skills",
    "slight",
    "slights",
    "soundproof",
    "spotlights",
    "switch",
    "switchboard",
    "swordplay",
    "synths",
    "thirds",
    "tights",
    "toothbrush",
    "township",
    "trucks",
    "truths",
    "twelfth",
    "twelfths",
    "twitch",
    "uprights",
    "walkthrough",
    "walkthroughs",
    "warmth",
    "washcloth",
    "watchdog",
    "watchdogs",
    "weightless",
    "weights",
    "widths",
    "widthwise",
    "windbreak",
    "windproof",
    "withdraw",
    "withdrawal",
    "withdrawals",
    "withdrawn",
    "withdraws",
    "workflow",
    "workflows",
    "workgroup",
    "workplace",
    "worksheet",
    "worksheets",
    "workshop",
    "workstreams",
    "worktree",
    "worktrees",
    "worldwide",
    "wretch",
    "wright",
    "yachts",
    "yardstick",
    "yields",
];

/// Whether `value`, written next to `name`, looks like a generated secret.
pub(super) fn looks_random(name: &str, value: &str) -> bool {
    value::looks_random(value)
        && (!FIELD_KEY.is_match(name) || rest_looks_random(&without_labels(value)))
}

/// Whether what is left of a value, or any part of it, looks generated. The
/// separators a word leaves behind would make it read as a path or a member.
fn rest_looks_random(rest: &str) -> bool {
    let joint = |c: char| !c.is_alphanumeric();
    value::looks_random(rest)
        || value::looks_random(rest.trim_matches(joint))
        || rest.split(joint).any(value::looks_random)
}

/// `value` without its references and listed words.
fn without_labels(value: &str) -> String {
    let literal = REFERENCE.replace_all(value, |found: &regex::Captures| {
        let generated = found["n"]
            .split(['.', '?'])
            .any(|part| part.len() >= GENERATED_NAME && value::looks_random(part));
        if generated {
            found[0].to_owned()
        } else {
            String::new()
        }
    });
    PART.replace_all(&literal, |found: &regex::Captures| {
        let word = found[0].to_ascii_lowercase();
        if WORDS.binary_search(&word.as_str()).is_ok() {
            String::new()
        } else {
            found[0].to_owned()
        }
    })
    .into_owned()
}

#[cfg(test)]
#[path = "literal_secret_field_key_tests.rs"]
mod tests;
