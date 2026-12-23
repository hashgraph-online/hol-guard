//! Ways people say that other people's work broke something, beyond the
//! plain "a teammate pushed a commit and the tests fail": "the export
//! stopped working after two merges", "several people touched routing and it
//! crashes". Each rule needs its words together, so an ordinary request that
//! shares one of them ("split this into three commits", "refactor merge so
//! it no longer copies") is not taken for a report.

/// Words that say work came in from someone.
const CAME_IN: [&str; 8] = [
    "merged",
    "landed",
    "shipped",
    "integrated",
    "refactored",
    "modified",
    "edited",
    "touched",
];
/// Words that, beside a count of commits, say they are already in, not
/// asked for: "after two merges", not "split this into two commits".
const ARRIVED: [&str; 21] = [
    "after",
    "since",
    "following",
    "landed",
    "merged",
    "shipped",
    "integrated",
    "pushed",
    "touched",
    "touching",
    "went",
    "came",
    "added",
    "caused",
    "made",
    "broke",
    "seems",
    "seem",
    "recent",
    "yesterday",
    "today",
];
/// One piece of someone's work.
const PIECE: [&str; 6] = ["commit", "merge", "refactor", "pr", "update", "change"];
/// Several pieces of someone's work.
const PIECES: [&str; 8] = [
    "commits", "pushes", "merges", "prs", "changes", "updates", "pieces", "edits",
];
/// Words that count more than one.
const MANY: [&str; 15] = [
    "several", "few", "multiple", "couple", "pair", "two", "three", "four", "five", "six", "seven",
    "eight", "both", "various", "many",
];
const PEOPLE: [&str; 4] = ["people", "devs", "developers", "teammates"];
/// What people did to the code.
const DID: [&str; 7] = [
    "touched",
    "changed",
    "pushed",
    "merged",
    "committed",
    "edited",
    "modified",
];
/// Words that, before a count of commits, ask for them: "make two commits".
const REQUEST: [&str; 7] = ["split", "squash", "make", "add", "write", "do", "create"];
/// Words that ask for a count after "into" or "as", which can also tell how
/// work came in: "landed as two changes".
const DIVIDE: [&str; 5] = ["split", "break", "divide", "squash", "separate"];
/// Arrival words that only say when, which a plan says as well: "implement
/// this today as two updates".
const WHEN: [&str; 6] = [
    "after",
    "since",
    "following",
    "recent",
    "yesterday",
    "today",
];
/// Words that say named work is in: "make the two commits we merged pass".
const IN: [&str; 6] = [
    "landed",
    "merged",
    "shipped",
    "integrated",
    "pushed",
    "committed",
];
/// Words that lead to where work goes, not to what became of it.
const PLACE: [&str; 8] = ["to", "for", "in", "on", "of", "into", "with", "about"];
/// Words between a request and its count: "make exactly two commits".
const ABOUT: [&str; 14] = [
    "a", "the", "another", "exactly", "at", "least", "most", "only", "just", "about", "up", "to",
    "more", "than",
];
/// Words that make what follows a goal, not a report: "so it no longer
/// copies", "make sure the build does not break".
const GOAL: [&str; 8] = [
    "so", "should", "must", "ensure", "sure", "until", "if", "when",
];
/// "n't" and "not" as they read once split at the apostrophe.
const NEVER: [&str; 9] = [
    "not", "t", "dont", "doesnt", "isnt", "wont", "cant", "nothing", "never",
];
const RUNS: [&str; 7] = [
    "work", "working", "works", "compile", "compiles", "build", "builds",
];

/// Whether the prompt names work that came in: "merged", "the last refactor".
pub(super) fn came_in(words: &[&str]) -> bool {
    (words.iter().enumerate())
        .any(|(at, word)| CAME_IN.contains(word) && !super::asked::denied(words, at))
        || named(words)
}

/// Whether the prompt is about the work that came in: something stopped
/// working, or it names the commit.
pub(super) fn about(words: &[&str]) -> bool {
    stopped(words) || named(words)
}

/// Whether the prompt says work is already in, rather than asking for it.
pub(super) fn arrived(words: &[&str]) -> bool {
    words.iter().any(|word| ARRIVED.contains(word))
}

/// "the latest commit", or "one commit" once it is in. The writer's own
/// ("my last commit") is not someone else's.
fn named(words: &[&str]) -> bool {
    let arrived = arrived(words);
    (words.windows(2).enumerate()).any(|(at, pair)| {
        PIECE.contains(&pair[1])
            && (matches!(pair[0], "last" | "latest" | "recent")
                || (matches!(pair[0], "one" | "single") && arrived))
            && !super::asked::denied(words, at)
            && !(at > 0 && words[at - 1] == "my")
    })
}

/// Whether the prompt says something no longer works.
pub(super) fn stopped(words: &[&str]) -> bool {
    let next = |at: usize| words.get(at).copied().unwrap_or("");
    let before = |at: usize, by: usize| &words[at.saturating_sub(by)..at];
    let any = |part: &[&str], of: &[&str]| part.iter().any(|word| of.contains(word));
    let since = any(words, &["after", "since"]);
    (words.iter().enumerate()).any(|(at, word)| match *word {
        "busted" | "breakage" | "outage" => true,
        // Not "a breaking change", which a release note describes.
        "breaking" => !next(at + 1).starts_with("change"),
        // Not "the crash reporter", a feature.
        "breaks" | "crashes" | "crashed" | "crashing" => !any(before(at, 6), &GOAL),
        "stops" if any(before(at, 6), &GOAL) || any(before(at, 3), &["that", "which"]) => false,
        "stopped" | "stops" | "quit" => {
            next(at + 1).ends_with("ing") || next(at + 2).ends_with("ing")
        }
        "longer" => before(at, 1) == ["no"] && !any(before(at, 5), &GOAL),
        "started" => since,
        word if RUNS.contains(&word) => any(before(at, 3), &NEVER) && !any(before(at, 6), &GOAL),
        _ => false,
    })
}

/// Whether the prompt counts more than one piece of work: "a pair of recent
/// changes", "more than one commit", "someone changed the config, someone
/// changed the lockfile".
pub(super) fn counted(words: &[&str]) -> bool {
    let next = |at: usize| words.get(at).copied().unwrap_or("");
    let after = |at: usize, by: usize| &words[at + 1..words.len().min(at + 1 + by)];
    let counts = (words.iter().enumerate()).any(|(at, word)| {
        if *word == "one" {
            return words[..at].ends_with(&["more", "than"])
                && (PIECE.contains(&next(at + 1)) || next(at + 1) == "push")
                && !requested(words, at + 1);
        }
        if !MANY.contains(word) && !number(word) {
            return false;
        }
        (after(at, 4).iter().zip(at + 1..)).any(|(word, piece)| {
            *word == "pushed" || (PIECES.contains(word) && !requested(words, piece))
        }) || (PEOPLE.contains(&next(at + 1))
            && (after(at + 1, 2).iter()).any(|word| DID.contains(word)))
    });
    let someone = (words.iter().enumerate())
        .filter(|(at, word)| {
            let did = if next(at + 1) == "else" {
                at + 2
            } else {
                at + 1
            };
            matches!(**word, "someone" | "somebody")
                && (DID.contains(&next(did)) || next(did) == "refactored")
        })
        .count();
    counts || someone > 1
}

/// Whether the prompt asks for the commits or changes the word at `piece`
/// names, rather than saying they came in: "split this into three small
/// commits", but not "the fix landed as two changes".
pub(super) fn requested(words: &[&str], piece: usize) -> bool {
    let near = piece.saturating_sub(4);
    let count = (near..piece).find(|&at| {
        MANY.contains(&words[at])
            || number(words[at])
            || (words[at] == "one" && words[..at].ends_with(&["more", "than"]))
    });
    let Some(mut at) = count else {
        // "into small commits"
        return (piece.saturating_sub(3)..piece).any(|at| asks(words, at));
    };
    // "the two commits we merged" are in, whatever is asked of them.
    let after = &words[piece + 1..words.len().min(piece + 4)];
    // Not "the two updates to merged cells", which says where they go, but
    // "the two changes in merged PR 42" are in.
    let said = after.iter().position(|word| IN.contains(word));
    let is_in = said.is_some_and(|said| {
        let work = words.get(piece + 2 + said);
        !after[..said].iter().any(|word| PLACE.contains(word))
            || (after[..said].contains(&"in") && work.is_some_and(|word| PIECE.contains(word)))
    });
    if at > 0 && words[at - 1] == "the" && is_in {
        return false;
    }
    while at > 0 && ABOUT.contains(&words[at - 1]) {
        at -= 1;
    }
    at > 0 && asks(words, at - 1)
}

/// Whether the word at `at` asks for the pieces of work after it.
fn asks(words: &[&str], at: usize) -> bool {
    let before = |by: usize| &words[at.saturating_sub(by)..at];
    match words[at] {
        "into" | "as" => {
            (before(6).iter()).any(|word| DIVIDE.contains(word))
                || !(before(4).iter()).any(|word| ARRIVED.contains(word) && !WHEN.contains(word))
        }
        word => REQUEST.contains(&word),
    }
}

/// A count from 2 to 99, so a year, line or issue number is not one.
fn number(word: &str) -> bool {
    word.len() <= 2 && word.parse::<u8>().is_ok_and(|count| count > 1)
}

#[cfg(test)]
#[path = "context_assistance_prompt_changes_reworded_tests.rs"]
mod tests;
