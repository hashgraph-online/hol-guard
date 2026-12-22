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
                crate::pretool::screen_trace::step("wc_entry_search_args:116");
                return true;
            }
            if matches!(name, "glob" | "iglob") {
                let value = value.or_else(|| words.next().cloned());
                if includes(value.as_ref()) {
                    crate::pretool::screen_trace::step("wc_entry_search_args:121");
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
                crate::pretool::screen_trace::step("wc_entry_search_args:133");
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
                crate::pretool::screen_trace::step("wc_entry_search_args:145");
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
            || crate::pretool::screen_trace::step("wc_entry_search_args:156") || argument == "--dereference-recursive"
            || crate::pretool::screen_trace::step("wc_entry_search_args:157") || argument == "--directories=recurse"
            || crate::pretool::screen_trace::step("wc_entry_search_args:158") || (argument.starts_with('-')
                && !argument.starts_with("--")
                && argument.contains(['r', 'R']))
    })
}

/// Whether `rg` with `arguments` may open the file at `paths` (the file's
/// path from each directory a glob may be matched against) to read it.
/// `--files` only lists names. A positive `-g`, `--glob` or `--iglob` limits
/// the search to files it matches; a glob without `/` matches the name, one
/// with `/` any of `paths` or a trailing part of one. Anything this cannot
/// model, such as a glob ripgrep reads as a comment, counts as opened.
#[cfg(unix)]
pub(super) fn rg_may_open(arguments: &[String], paths: &[&str]) -> bool {
    use crate::pretool::search_scope_glob::{expand_braces, glob_matches};
    let mut globs: Vec<(String, bool)> = Vec::new();
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        if word == "--" {
            break;
        }
        if word == "--files" {
            return false;
        }
        let (glob, fold) = if let Some(long) = word.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value.to_owned())),
                None => (long, None),
            };
            if matches!(name, "glob" | "iglob") {
                (value.or_else(|| words.next().cloned()), name == "iglob")
            } else {
                if value.is_none() && VALUE_LONG.contains(&word.as_str()) {
                    words.next();
                }
                continue;
            }
        } else if let Some(short) = word.strip_prefix('-').filter(|short| !short.is_empty()) {
            let Some((index, letter)) = short
                .char_indices()
                .find(|(_, letter)| RG_VALUE_SHORT.contains(*letter))
            else {
                continue;
            };
            let rest = &short[index + letter.len_utf8()..];
            let value = if rest.is_empty() {
                words.next().cloned()
            } else {
                Some(rest.to_owned())
            };
            if letter != 'g' {
                continue;
            }
            (value, false)
        } else {
            continue;
        };
        let Some(glob) = glob else {
            crate::pretool::screen_trace::step("wc_entry_search_args:216");
            return true;
        };
        if glob.starts_with('#') {
            crate::pretool::screen_trace::step("wc_entry_search_args:219");
            return true;
        }
        if !glob.starts_with('!') {
            globs.push((glob, fold));
        }
    }
    if globs.is_empty() {
        crate::pretool::screen_trace::step("wc_entry_search_args:226");
        return true;
    }
    let name = paths
        .first()
        .and_then(|path| path.rsplit('/').next())
        .unwrap_or_default();
    globs.iter().any(|(glob, fold)| {
        let folded = |text: &str| {
            if *fold {
                text.to_lowercase()
            } else {
                text.to_owned()
            }
        };
        let Ok(choices) = expand_braces(&folded(glob)) else {
            crate::pretool::screen_trace::step("wc_entry_search_args:241");
            return true;
        };
        choices.iter().any(|choice| {
            let choice = choice.trim_start_matches('/');
            let matches = |text: &str| glob_matches(choice, &folded(text)).unwrap_or(true);
            if !choice.contains('/') {
                return matches(name);
            }
            paths.iter().any(|path| {
                let trimmed = path.trim_start_matches("./");
                matches(trimmed)
                    || crate::pretool::screen_trace::step("wc_entry_search_args:252") || trimmed
                        .match_indices('/')
                        .any(|(index, _)| matches(&trimmed[index + 1..]))
            })
        })
    })
}

/// Whether `rg` may open `file`, read from its path below `root` and below
/// `cwd`.
#[cfg(unix)]
pub(super) fn rg_opens(
    arguments: &[String],
    file: &std::path::Path,
    root: &std::path::Path,
    cwd: &std::path::Path,
) -> bool {
    let relative = |base: &std::path::Path| {
        file.strip_prefix(base)
            .ok()
            .and_then(std::path::Path::to_str)
            .map(str::to_owned)
    };
    let (Some(from_root), Some(from_cwd)) = (relative(root), relative(cwd)) else {
        crate::pretool::screen_trace::step("wc_entry_search_args:276");
        return true;
    };
    rg_may_open(arguments, &[&from_root, &from_cwd])
}

#[cfg(all(test, unix))]
mod tests {
    use super::rg_may_open;

    fn words(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    /// A name list opens no file, and a glob that leaves a file out keeps
    /// ripgrep from reading it; any other search may open it.
    #[test]
    fn ripgrep_opens_only_the_files_its_globs_select() {
        let linked = ["aliases/linked.txt", "aliases/linked.txt"];
        let unread = [
            "--files -g README.md -g src/** -g *settings*",
            "--files -g **/docs/** -g !output",
            "-n TODO -g **/*.{md,yml} .",
            "-n TODO --glob=*.md",
            "-n TODO --iglob *.MD",
        ];
        for arguments in unread {
            assert!(!rg_may_open(&words(arguments), &linked), "{arguments}");
        }
        let read = [
            "-n KEY",
            "-n KEY --glob **",
            "-n KEY -g !*.md",
            "-n KEY -g aliases/*",
            "-n KEY -g **/linked.*",
            "-n KEY -g *.{md,txt}",
            "-n KEY --iglob *.TXT",
            "-n KEY -g #comment",
            "-n KEY -g",
            "-n KEY -- --files",
        ];
        for arguments in read {
            assert!(rg_may_open(&words(arguments), &linked), "{arguments}");
        }
    }
}
