//! `git ls-files docs | xargs wc -l` hands the reader the files a listing
//! found, as `wc -l $(git ls-files docs)` does.

use super::words::unquoted;

/// Where an `xargs` stage puts the names it was handed.
pub(super) struct Piped {
    /// The stage `xargs` is in. Every stage before it is the listing.
    pub(super) stage: usize,
    /// The word of that stage naming the program it runs.
    pub(super) child: usize,
    /// The words the names stand in for, with `-I`. Without it they follow
    /// the last word.
    pub(super) marked: Option<Vec<usize>>,
    /// Whether names end in a NUL byte, so nothing in one splits it.
    pub(super) null_separated: bool,
    /// Whether `-r` keeps the program from running when nothing was listed.
    pub(super) needs_names: bool,
}

/// The first `xargs` of a pipeline, with options that only say how many names
/// go to one run and where. `-a` reads another list, `-p` asks on the terminal
/// and `-d` or `-E` cuts the list elsewhere.
pub(super) fn piped(stages: &[Vec<String>]) -> Option<Piped> {
    let stage = stages
        .iter()
        .position(|words| words.first().is_some_and(|word| word == "xargs"))
        .filter(|stage| *stage > 0)?;
    let words = &stages[stage];
    let count = |text: &str| {
        (1..=3).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit())
    };
    let (mut at, mut marker) = (1, None);
    let (mut null_separated, mut needs_names, mut batched) = (false, false, false);
    while let Some(word) = words.get(at).filter(|word| word.starts_with('-')) {
        at += 1;
        batched |= ["-n", "-L", "--max-args="]
            .iter()
            .any(|name| word.starts_with(name));
        match word.as_str() {
            "-0" | "--null" => null_separated = true,
            "-r" | "--no-run-if-empty" => needs_names = true,
            "-n" | "-P" | "-L" => {
                count(words.get(at)?).then_some(())?;
                at += 1;
            }
            "-I" => {
                marker = Some(unquoted(words.get(at)?));
                at += 1;
            }
            _ if word.starts_with("-I") => marker = Some(unquoted(&word[2..])),
            _ => {
                let number = ["-n", "-P", "-L", "--max-args=", "--max-procs="]
                    .iter()
                    .find_map(|name| word.strip_prefix(name))?;
                count(number).then_some(())?;
            }
        }
    }
    let marked = match marker {
        None => None,
        // Only one of the two takes effect, and which one depends on their
        // order and on the version of `xargs`.
        Some(_) if batched => return None,
        Some(marker) => {
            if marker.is_empty()
                || !marker
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '{' | '}' | '%' | '@' | '_'))
            {
                return None;
            }
            let mut found = Vec::new();
            for (index, word) in words.iter().enumerate().skip(at) {
                match unquoted(word) {
                    word if word == marker => found.push(index),
                    // `{}.bak` is another file than the one that was listed.
                    word if word.contains(&marker) => return None,
                    _ => {}
                }
            }
            (!found.is_empty()).then_some(())?;
            Some(found)
        }
    };
    (at < words.len()).then_some(Piped {
        stage,
        child: at,
        marked,
        null_separated,
        needs_names,
    })
}
