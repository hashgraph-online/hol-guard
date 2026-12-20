//! How `rg` and `grep` read their arguments, for the protected-object
//! screen: which words are the folders a search walks, and whether the
//! search reaches files its ignore rules would hide.

/// Short options of `rg` that take a value.
const RG_VALUE_SHORT: &str = "ABCEMTdefgjmrt";
/// Short options of `grep` that take a value.
const GREP_VALUE_SHORT: &str = "ABCDdefm";
/// Long options of `rg` and `grep` that take a value as the next word.
/// `grep --color` takes its value only after `=`.
const VALUE_LONG: &[&str] = &[
    "--after-context",
    "--before-context",
    "--binary-files",
    "--color",
    "--colors",
    "--context",
    "--context-separator",
    "--devices",
    "--directories",
    "--encoding",
    "--engine",
    "--exclude",
    "--exclude-dir",
    "--exclude-from",
    "--field-context-separator",
    "--field-match-separator",
    "--file",
    "--glob",
    "--iglob",
    "--ignore-file",
    "--include",
    "--label",
    "--max-columns",
    "--max-count",
    "--max-depth",
    "--max-filesize",
    "--path-separator",
    "--pre",
    "--pre-glob",
    "--regexp",
    "--replace",
    "--sort",
    "--sortr",
    "--threads",
    "--type",
    "--type-add",
    "--type-clear",
    "--type-not",
];

/// The operands a search reads as files or folders: everything but options,
/// their values and, unless `-e` or `-f` supplied it, the pattern.
pub(super) fn search_operands(arguments: &[String], rg: bool) -> Vec<&String> {
    let value_short = if rg { RG_VALUE_SHORT } else { GREP_VALUE_SHORT };
    let mut operands = Vec::new();
    let mut pattern_given = false;
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        if word == "--" {
            operands.extend(words.by_ref());
            break;
        }
        if let Some(long) = word.strip_prefix("--") {
            let name = long.split('=').next().unwrap_or(long);
            if matches!(name, "file" | "regexp") {
                pattern_given = true;
            }
            if !long.contains('=')
                && VALUE_LONG.contains(&word.as_str())
                && (rg || word != "--color")
            {
                words.next();
            }
            continue;
        }
        if let Some(short) = word.strip_prefix('-').filter(|short| !short.is_empty()) {
            for (index, letter) in short.char_indices() {
                if !value_short.contains(letter) {
                    continue;
                }
                if matches!(letter, 'e' | 'f') {
                    pattern_given = true;
                }
                if index + letter.len_utf8() == short.len() {
                    words.next();
                }
                break;
            }
            continue;
        }
        operands.push(word);
    }
    if !pattern_given && !operands.is_empty() {
        operands.remove(0);
    }
    operands
}

/// Whether `rg` searches past its ignore rules: `-u` (alone or bundled, as
/// in `-uH`), `--no-ignore*`, `--unrestricted`, or an inclusion glob. A glob
/// starting with `!` only excludes, so it leaves the ignore rules in force.
pub(super) fn rg_widens_reach(arguments: &[String]) -> bool {
    let includes = |glob: Option<&String>| glob.is_none_or(|glob| !glob.starts_with('!'));
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        if word == "--" {
            break;
        }
        if let Some(long) = word.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value.to_owned())),
                None => (long, None),
            };
            if name.starts_with("no-ignore") || name == "unrestricted" {
                return true;
            }
            if matches!(name, "glob" | "iglob") {
                let value = value.or_else(|| words.next().cloned());
                if includes(value.as_ref()) {
                    return true;
                }
            } else if value.is_none() && VALUE_LONG.contains(&word.as_str()) {
                words.next();
            }
            continue;
        }
        let Some(short) = word.strip_prefix('-').filter(|short| !short.is_empty()) else {
            continue;
        };
        for (index, letter) in short.char_indices() {
            if letter == 'u' {
                return true;
            }
            if !RG_VALUE_SHORT.contains(letter) {
                continue;
            }
            let rest = &short[index + letter.len_utf8()..];
            let value = if rest.is_empty() {
                words.next().cloned()
            } else {
                Some(rest.to_owned())
            };
            if letter == 'g' && includes(value.as_ref()) {
                return true;
            }
            break;
        }
    }
    false
}

pub(super) fn recursive_grep(arguments: &[String]) -> bool {
    arguments.iter().any(|argument| {
        argument == "--recursive"
            || argument == "--dereference-recursive"
            || argument == "--directories=recurse"
            || (argument.starts_with('-')
                && !argument.starts_with("--")
                && argument.contains(['r', 'R']))
    })
}
