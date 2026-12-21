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

/// Words for a prompt about more than one commit.
const SEVERAL: [&str; 4] = ["commits", "several", "few", "multiple"];

/// Whether `prompt` says more than one commit came in.
pub(super) fn several(prompt: &str) -> bool {
    let lower = prompt.to_lowercase();
    (lower.split(|c: char| !c.is_alphanumeric())).any(|word| SEVERAL.contains(&word))
}

/// The `git log --first-parent` arguments that list what [`base`] reads.
pub(super) fn log_count(several: bool) -> String {
    format!("-n{}", if several { MAX_COMMITS + 1 } else { 2 })
}

/// The commit a note starts from, read from `git log --format='%H %ct'`
/// lines, newest first: the newest commit's parent, or with `several` the
/// parent of the oldest commit made within a day of the newest, at most
/// [`MAX_COMMITS`] back. None when the newest commit has no parent.
pub(super) fn base(log: &str, several: bool) -> Option<String> {
    let entries: Vec<(&str, i64)> = (log.lines())
        .filter_map(|line| {
            let (id, time) = line.trim().split_once(' ')?;
            Some((id, time.trim().parse().ok()?))
        })
        .collect();
    let (_, newest) = *entries.first()?;
    if !several {
        return entries.get(1).map(|(id, _)| (*id).to_owned());
    }
    let older = entries.iter().enumerate().skip(1);
    let before = older
        .clone()
        .find(|(at, (_, time))| newest - time > DAY_SECONDS || *at == MAX_COMMITS);
    // A history shorter than the limit, all from the same day, starts at its
    // oldest commit: the first commit has no parent to compare against.
    before
        .or_else(|| older.last())
        .map(|(_, (id, _))| (*id).to_owned())
}

#[cfg(test)]
#[path = "context_assistance_prompt_changes_newest_tests.rs"]
mod tests;
