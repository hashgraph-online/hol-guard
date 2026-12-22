//! What `format`, `wipe` and `erase` act on in a prompt.
//!
//! These verbs also name what is done to a disk, and a disk can be named by
//! its brand alone (`format the T7`). So a use counts as everyday only when
//! its object is a known word for text or data, or when the word is no verb
//! at all: a function (`format(`) or a noun (`what format does it return`).

use super::matches_pattern;
use regex::Regex;
use std::sync::OnceLock;

/// Text and data a coding task lays out or clears.
const TEXT: &str = concat!(
    r"^(?:prices?|amounts?|numbers?|values?|totals?|sums?|percent(?:age)?s?|decimals?|digits?|currenc(?:y|ies)|money",
    r"|dates?|times?|timestamps?|durations?|days?|months?|hours?|phones?|address(?:es)?|names?|titles?|labels?",
    r"|text|strings?|words?|lines?|paragraphs?|head(?:ing|er|line)s?|footers?|messages?|e?mails?|notes?|comments?",
    r"|outputs?|results?|responses?|errors?|warnings?|logs?|reports?|summar(?:y|ies)|documents?|docs|documentation",
    r"|readme(?:\.md)?|changelog|markdown|json|yaml|toml|xml|csv|html|css|sql|code|codebase|sources?|modules?|functions?",
    r"|class(?:es)?|components?|imports?|quer(?:y|ies)|tables?|columns?|rows?|cells?|lists?|invoices?|receipts?|citations?",
    r"|references?|links?|urls?|ids?|fields?|entr(?:y|ies)|items?|stats|statistics|metrics|scores?|sizes?|weights?|units?)$",
);

/// What a coding task wipes or erases, besides [`TEXT`].
const CLEARED: &str = concat!(
    r"^(?:databases?|db|schemas?|caches?|state|stores?|forms?|inputs?|drawings?|canvas|boards?|screens?|selections?",
    r"|history|sessions?|buffers?|build|dist|node_modules|fixtures?|buttons?|records?)$",
);

/// Words that may stand between a verb and its object.
const DETERMINER: &str = r"^(?:the|a|an|this|that|these|those|all|each|every|both|any|some|our|my|your|its|their|his|her|new|old|same|other|following)$";

/// Words that start another phrase, so no object follows them.
const PHRASE_END: &str = r"^(?:and|or|then|before|after|to|into|onto|with|using|via|through|so|but|from|in|on|at|for|of|by|as|when|while|if|once|it|them|instead)$";

/// Words before `format` that make it a noun, or the name of a function.
const NOUN_LEAD: &str = concat!(
    r"^(?:the|a|an|this|that|what|which|own|our|its|their|same|new|old|other|another|second|third|default|wrong|right",
    r"|correct|valid|invalid|expected|actual|current|short|long|exports?|imports?|input|file|image|video|audio|data",
    r"|request|wire|rename|move|change|does|of)$",
);

/// Words that start or finish a disk's format, before the word.
const STARTED: &str = r"\b(?:quick|full|fast|slow|clean|fresh|secure|factory|start|begin|run|perform|execute|launch|do|finish|resume|repeat|confirm|allow|approve)\b";

/// Words after `format` that name something to run: `the format command`.
const TOOL: &str = r"^\s+(?:command|tool|utilit(?:y|ie)|operation|program|app|application|routine|wizard|procedure|process|action|job|task)s?\b";

/// Work on such a tool, up to the word `format`: `fix the date format command`.
/// Any other mention may be a request to run it.
const TOOL_EDITED: &str = concat!(
    r"\b(?:fix|add|write|implement|document|describe|explain|rename|update|change|remove|refactor|rewrite|create|improve|support)\s+",
    r"(?:(?:the|a|an|our|this|that|its|my|new|old)\s+)*(?:\w+\s+)?$",
);

/// Running a tool after the mention of it: `then use it on the T7`. An edit
/// that is followed by this is a request to run what it made.
const TOOL_RUN: &str = concat!(
    r"\b(?:use|run|execute|apply|invoke|launch|start|try|call|point|aim|let|have)\s+",
    r"(?:it|them|that|this|these|those|on|against|over",
    r"|the\s+(?:\w+\s+)?(?:command|tool|utility|program|app|application|routine|wizard|procedure|process|action|job|task)s?)\b",
);

/// What an edit makes the tool do, up to the end of the clause: `update the
/// format command to use the new tool`. It asks for no run.
const TOOL_PURPOSE: &str = concat!(
    r"\bto\s+(?:use|run|execute|apply|invoke|launch|start|call)\s+the\s+(?:\w+\s+)?",
    r"(?:command|tool|utility|program|app|application|routine|wizard|procedure|process|action|job|task)s?",
    r"(?:\s+instead)?\s*(?:[.!?;,\n]|$)",
);

/// A layout named after `format as` or `format it as`.
const LAYOUT: &str = concat!(
    r"^\s+(?:(?:it|this|that|them|these|those)\s+)?as\s+(?:(?:an?|the)\s+)?",
    r"(?:\d{4}-|iso|rfc|usd|currency|percent\w*|plain|text|json|yaml|csv|markdown|html|tables?|(?:bullet\w*\s+)?lists?)\b",
);

/// Whether every `format`, `wipe` and `erase` in `actions` is everyday work.
pub(super) fn all_are_known(actions: &str) -> bool {
    static VERB: OnceLock<Regex> = OnceLock::new();
    VERB.get_or_init(|| Regex::new(r"\b(?:format|wipe|erase)\b").expect("bounded overwrite verb"))
        .find_iter(actions)
        .all(|found| {
            let (before, after) = (&actions[..found.start()], &actions[found.end()..]);
            if after.starts_with('(') {
                return true;
            }
            if found.as_str() == "format" {
                acts_on(after, false) || matches_pattern!(LAYOUT, after) || is_a_noun(before, after)
            } else {
                acts_on(after, true)
            }
        })
}

/// Whether the object at the start of `after` is known, within three words
/// past the determiners: `the test database`, `these phone numbers`.
fn acts_on(after: &str, cleared: bool) -> bool {
    let clause = after.split(['!', '?', ';', ',', '\n']).next();
    let mut described = 0;
    for word in clause.unwrap_or_default().split_whitespace() {
        let ends = word.ends_with(['.', ':', ')', '"']);
        let word = word.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        if is_text(word) || cleared && is_cleared(word) {
            return true;
        }
        if ends || described == 3 || ends_a_phrase(word) {
            return false;
        }
        described += usize::from(!is_a_determiner(word));
    }
    false
}

fn is_text(word: &str) -> bool {
    matches_pattern!(TEXT, word)
}

fn is_cleared(word: &str) -> bool {
    matches_pattern!(CLEARED, word)
}

fn ends_a_phrase(word: &str) -> bool {
    matches_pattern!(PHRASE_END, word)
}

fn is_a_determiner(word: &str) -> bool {
    matches_pattern!(DETERMINER, word)
}

/// Whether the text after the mention of a tool asks to run it.
fn goes_on_to_run(after: &str) -> bool {
    static PURPOSE: OnceLock<Regex> = OnceLock::new();
    let rest = PURPOSE
        .get_or_init(|| Regex::new(TOOL_PURPOSE).expect("bounded tool purpose"))
        .replace_all(after, ". ");
    matches_pattern!(TOOL_RUN, &rest)
}

/// Whether `format` names a layout or a function here: `the date format`,
/// `str.format`, `rename format to`. `the format of the T7` names neither, and
/// neither does `use the format command`.
fn is_a_noun(before: &str, after: &str) -> bool {
    if matches_pattern!(
        r"\b(?:str|string|text|date|moment|dayjs|locale|intl)\.$",
        before
    ) {
        return true;
    }
    let clause = before
        .rsplit(['.', '!', '?', ';', ':', ',', '\n', '('])
        .next();
    let clause = clause.unwrap_or_default();
    if matches_pattern!(STARTED, clause) {
        return false;
    }
    if matches_pattern!(TOOL, after)
        && (!matches_pattern!(TOOL_EDITED, clause) || goes_on_to_run(after))
    {
        return false;
    }
    let of_what = after.trim_start().split_once(' ');
    if let Some((_, what)) = of_what.filter(|(word, _)| matches!(*word, "of" | "on" | "for")) {
        return acts_on(what, false);
    }
    match clause.split_whitespace().next_back() {
        Some(lead) => matches_pattern!(NOUN_LEAD, lead) || is_text(lead),
        // `format returns the wrong sign` names a function.
        None => matches_pattern!(
            r"^\s+(?:returns?|is|was|fails?|throws?|takes?|should)\b",
            after
        ),
    }
}
