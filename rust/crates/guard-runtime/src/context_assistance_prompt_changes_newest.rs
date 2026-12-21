//! Where a note on the newest change starts. A prompt about someone else's
//! change or a failure gets the newest commit. One that says several commits
//! came in ("teammates pushed a few commits and the suite fails") gets every
//! commit made the same day as the newest, up to [`MAX_COMMITS`]: shown only
//! the newest, an agent fixed what that one broke, ran the tests it named and
//! stopped with the rest of the suite still failing.

/// The most commits a note on several commits starts before.
pub(super) const MAX_COMMITS: usize = 8;

/// How far before the newest commit another still counts as the same batch.
const DAY_SECONDS: i64 = 24 * 60 * 60;

/// Words that name more than one commit on their own.
const PLURAL: [&str; 2] = ["commits", "pushes"];
/// Words after which "commits" is a verb: "a teammate commits one fix",
/// unless one of [`NOUN`] comes before it: "the commits this morning".
const OBJECT: [&str; 9] = [
    "a", "an", "one", "the", "this", "that", "my", "our", "their",
];
/// Words before "commits" or "pushes" that make it a noun.
const NOUN: [&str; 15] = [
    "the", "these", "those", "recent", "new", "last", "latest", "some", "my", "our", "their",
    "his", "her", "its", "your",
];
/// Words for pushing, after which "several times" counts pushes.
const PUSHED: [&str; 3] = ["pushed", "committed", "merged"];
/// Words that say there are several of the next word or two.
const SEVERAL: [&str; 3] = ["several", "few", "multiple"];
/// What those words must count for the prompt to be about several commits:
/// "a few tests fail" is about one commit's failing tests, and "a few tests
/// push data" uses "push" as a verb.
const COUNTED: [&str; 4] = ["commits", "pushes", "pushed", "changes"];

/// Whether `prompt` says more than one commit came in, not counting commits
/// it asks for: "split the fix into three commits".
pub(super) fn several(prompt: &str) -> bool {
    let lower = prompt.to_lowercase();
    let words: Vec<&str> = (lower.split(|c: char| !c.is_alphanumeric()))
        .filter(|word| !word.is_empty())
        .collect();
    let next = |at: usize| words.get(at + 1).copied().unwrap_or("");
    let back = |at: usize, by: usize| at.checked_sub(by).map_or("", |at| words[at]);
    // "pushed several times" or "pushed a few times".
    let pushed = |at: usize| {
        PUSHED.contains(&back(at, 1))
            || (matches!(back(at, 1), "a" | "an") && PUSHED.contains(&back(at, 2)))
    };
    (words.iter().enumerate()).any(|(at, word)| {
        let came_in = |at: usize| !super::reworded::requested(&words, at);
        (PLURAL.contains(word)
            && came_in(at)
            && (!OBJECT.contains(&next(at)) || NOUN.contains(&back(at, 1))))
            || (SEVERAL.contains(word)
                && ((at + 1..words.len().min(at + 3))
                    .any(|next| COUNTED.contains(&words[next]) && came_in(next))
                    || (next(at) == "times" && pushed(at))))
    }) || super::reworded::counted(&words)
}

/// The `git log --first-parent` arguments that list what [`base`] reads.
pub(super) fn log_count(several: bool) -> String {
    format!("-n{}", if several { MAX_COMMITS + 1 } else { 2 })
}

/// The commit a note starts from, read from `git log --format='%H %ct'`
/// lines, newest first: the newest commit's parent, or with `several` the
/// parent of the oldest commit made within a day of the newest, at most
/// [`MAX_COMMITS`] back, with how many commits that starts before. None
/// when the newest commit has no parent.
pub(super) fn base(log: &str, several: bool) -> Option<(String, usize)> {
    let entries: Vec<(&str, i64)> = (log.lines())
        .filter_map(|line| {
            let (id, time) = line.trim().split_once(' ')?;
            Some((id, time.trim().parse().ok()?))
        })
        .collect();
    let (_, newest) = *entries.first()?;
    if !several {
        return entries.get(1).map(|(id, _)| ((*id).to_owned(), 1));
    }
    // Commit times need not fall along first-parent history, so look at the
    // whole window for the oldest commit within the day.
    let last = (entries.iter().take(MAX_COMMITS))
        .rposition(|(_, time)| newest - time <= DAY_SECONDS)
        .unwrap_or(0);
    // A history shorter than the limit, all from the same day, starts at its
    // oldest commit: the first commit has no parent to compare against.
    let at = (last + 1).min(entries.len() - 1);
    (at > 0).then(|| (entries[at].0.to_owned(), at))
}

#[cfg(test)]
#[path = "context_assistance_prompt_changes_newest_tests.rs"]
mod tests;
