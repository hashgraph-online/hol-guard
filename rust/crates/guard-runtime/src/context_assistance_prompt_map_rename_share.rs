//! How a rename list's lines are shared between the files holding the name.
//!
//! Filled in file order, one file naming the old name on more lines than the
//! list holds left every later file out: the note then told the agent those
//! files "also need the rename" without their lines, and it opened each one.
//! Each file now gets an even share first, and lines a file does not need go
//! to the files before it in order.

/// Offers each file's lines to `fits` for `entries`, up to that file's share
/// of `limit`. Returns whether every line was offered and fitted, and how
/// many files had a line fit.
pub(super) fn shared(
    lines: Vec<Vec<String>>,
    limit: usize,
    entries: &mut Vec<String>,
    fits: &mut impl FnMut(String, &mut Vec<String>, usize) -> bool,
) -> (bool, usize) {
    let wanted: Vec<usize> = lines.iter().map(Vec::len).collect();
    let mut whole = true;
    let mut listed = 0;
    for (file, share) in lines.into_iter().zip(shares(&wanted, limit)) {
        whole &= share == file.len();
        let mut shown = false;
        for entry in file.into_iter().take(share) {
            let count = entries.len();
            let fit = fits(entry, entries, count);
            whole &= fit;
            shown |= fit;
        }
        listed += usize::from(shown);
    }
    (whole, listed)
}

/// How many of its `wanted` lines each file may list within `limit`: the
/// highest even share every file can have, then one more line each, in file
/// order, while room is left.
fn shares(wanted: &[usize], limit: usize) -> Vec<usize> {
    let most = wanted.iter().copied().max().unwrap_or(0);
    let total = |level: usize| {
        wanted
            .iter()
            .map(|lines| (*lines).min(level))
            .sum::<usize>()
    };
    let mut level = 0;
    while level < most && total(level + 1) <= limit {
        level += 1;
    }
    let mut given: Vec<usize> = wanted.iter().map(|lines| (*lines).min(level)).collect();
    let mut left = limit.saturating_sub(total(level));
    for (share, lines) in given.iter_mut().zip(wanted) {
        if left == 0 {
            break;
        }
        if *share < *lines {
            *share += 1;
            left -= 1;
        }
    }
    given
}

#[cfg(test)]
#[path = "context_assistance_prompt_map_rename_share_tests.rs"]
mod tests;
