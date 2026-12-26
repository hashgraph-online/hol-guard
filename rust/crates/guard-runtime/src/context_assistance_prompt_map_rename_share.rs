//! How a rename list's lines are shared between the files holding the name.
//!
//! Filled in file order, one file naming the old name on more lines than the
//! list holds left every later file out: the note then told the agent those
//! files "also need the rename" without their lines, and it opened each one.
//! Each file now gets an even share first, and lines a file does not need go
//! to the files before it in order. Only line numbers are kept until a
//! line is offered, so a file naming the old name on thousands of lines
//! does not hold thousands of written lines.

/// Offers each file's lines, written by `show` from its line numbers, to
/// `fits` for `entries`, up to that file's share of `limit`. Lines are
/// offered a round at a time, one per file, so one file's long lines cannot
/// use up the note's length before a later file lists any; a line that does
/// not fit is passed over without using the file's share. The list keeps
/// file order. Returns whether every line fitted, and how many files had a
/// line fit.
pub(super) fn shared<F: Copy>(
    lines: Vec<(F, Vec<usize>)>,
    limit: usize,
    show: impl Fn(F, usize) -> String,
    entries: &mut Vec<String>,
    fits: &mut impl FnMut(String, &mut Vec<String>, usize) -> bool,
) -> (bool, usize) {
    let wanted: Vec<usize> = lines.iter().map(|(_, numbers)| numbers.len()).collect();
    let given = shares(&wanted, limit);
    let mut whole = given == wanted;
    let mut chosen: Vec<Vec<String>> = vec![Vec::new(); lines.len()];
    let mut shown = vec![0; lines.len()];
    let mut next = vec![0; lines.len()];
    let mut taken = entries.len();
    let mut offered = true;
    while offered {
        offered = false;
        for (index, (file, numbers)) in lines.iter().enumerate() {
            while shown[index] < given[index] && next[index] < numbers.len() {
                let number = numbers[next[index]];
                next[index] += 1;
                offered = true;
                if fits(show(*file, number), &mut chosen[index], taken) {
                    shown[index] += 1;
                    taken += 1;
                    break;
                }
                whole = false;
            }
        }
    }
    entries.extend(chosen.into_iter().flatten());
    (whole, shown.iter().filter(|count| **count > 0).count())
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

#[path = "context_assistance_prompt_map_rename_unread.rs"]
pub(super) mod unread;

#[cfg(test)]
#[path = "context_assistance_prompt_map_rename_share_tests.rs"]
mod tests;
