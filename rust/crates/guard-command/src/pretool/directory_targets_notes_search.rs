//! A search of named files that follows a `cd` into a tool folder.
//!
//! `cd ~/.agents/skills/release-notes && grep -n Rules SKILL.md` opens the one
//! file `grep -n Rules ~/.agents/skills/release-notes/SKILL.md` opens. This
//! module reads which files such a step names, and proves the step only when
//! the direct spelling is proved from the folder the session is in. A search
//! that walks a folder, or takes its patterns or options from a file, names no
//! file here and keeps its review.

use std::path::Path;

use crate::CommandSegmentV1;

/// Flags `grep` and `rg` share that change matching or layout only.
const SHARED_FLAGS: &str = "ivnclowxFHs";

/// Options whose next word, or attached text, is a count.
const COUNTS: &str = "ABCm";

/// Positions, in the step's arguments, of the files it searches. `None` for
/// any other program, any option not listed here, and a step naming no file.
pub(super) fn named_search_files(step: &CommandSegmentV1) -> Option<Vec<usize>> {
    let rg = match step.executable.as_deref() {
        Some("grep") => false,
        Some("rg") => true,
        _ => return None,
    };
    let mut positions = Vec::new();
    let mut pattern_given = false;
    let mut words = step.arguments.iter().enumerate();
    while let Some((index, word)) = words.next() {
        if word == "--" {
            positions.extend(words.by_ref().map(|(index, _)| index));
            break;
        }
        let Some(option) = word.strip_prefix('-').filter(|option| !option.is_empty()) else {
            positions.push(index);
            continue;
        };
        if matches!(word.as_str(), "--color=never" | "--color=auto")
            || (rg && matches!(word.as_str(), "--no-heading" | "--no-filename"))
            || (!rg && digits(option))
        {
            continue;
        }
        if option == "e" {
            words.next()?;
            pattern_given = true;
            continue;
        }
        let (counted, value) = match option.find(|letter| COUNTS.contains(letter)) {
            Some(at) => (&option[..at], Some(&option[at + 1..])),
            None => (option, None),
        };
        if !counted.chars().all(|letter| {
            SHARED_FLAGS.contains(letter) || (!rg && matches!(letter, 'E' | 'G' | 'h' | 'q'))
        }) {
            return None;
        }
        match value {
            Some("") => {
                if !digits(words.next()?.1) {
                    return None;
                }
            }
            Some(value) if !digits(value) => return None,
            _ => {}
        }
    }
    if !pattern_given && !positions.is_empty() {
        positions.remove(0);
    }
    // The shell rewrites these words before the program reads them, so the
    // spelling here would not be the file that is opened.
    let plain = |index: &usize| {
        let word = &step.arguments[*index];
        !word.is_empty()
            && !word.starts_with(['~', '-'])
            && !word.contains(['*', '?', '[', '{', '$', '`', '\\'])
    };
    (!positions.is_empty() && positions.iter().all(plain)).then_some(positions)
}

fn digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether the shell hands the program every word of `text` unchanged. An
/// unquoted `Rul*` becomes the names it matches in the entered folder: the
/// first is the pattern and the rest are files no check has seen. Text the
/// word reader cannot split is not proved either.
fn words_stay_as_written(text: &str) -> bool {
    crate::pretool::listing_reads::quoted_words(text).is_some_and(|words| {
        words
            .iter()
            .all(|word| !word.unquoted_glob && !word.unquoted_expansion)
    })
}

/// Whether the step's direct spelling, with each file written out below
/// `directory`, is proved from the folder the session is in. Every file must
/// exist as a regular file: `rg` walks a folder it is given.
pub(super) fn direct_search_proven(
    step: &CommandSegmentV1,
    directory: &Path,
    context: crate::pretool::PathContext<'_>,
) -> bool {
    if !words_stay_as_written(&step.text) {
        return false;
    }
    let Some(positions) = named_search_files(step) else {
        return false;
    };
    let mut arguments = step.arguments.clone();
    for index in positions {
        let file = directory.join(&arguments[index]);
        if !file.is_file() {
            return false;
        }
        let Some(file) = file.to_str() else {
            return false;
        };
        arguments[index] = file.to_owned();
    }
    crate::pretool::search::safe_named_file_search(
        step.executable.as_deref() == Some("rg"),
        &arguments,
        &step.text,
        context,
    )
}
