//! `ls` operands, including recursion, quoted literals and globs.
//!
//! The parser hands over unquoted words, so a bracket in an argument cannot
//! say whether the shell treats it as a glob. The segment text can: a word
//! whose glob characters are all inside quotes is a literal name (Next.js
//! route directories such as `[slug]`), while an unquoted `*`, `?` or `[` is
//! expanded by the proof itself and every match is checked.

use super::read_paths::hidden_listing;
use super::{safe_reads, search};

#[path = "du_quiet_summary.rs"]
pub(super) mod du_quiet;
#[path = "listing_glob_matches.rs"]
mod glob_matches;
#[path = "listing_leaf_glob.rs"]
mod leaf_glob;
#[path = "listing_shared_root_glob.rs"]
mod shared_root_glob;
pub(super) use glob_matches::lists_like_its_matches;
pub(super) use leaf_glob::{leaf_glob_operand, matched_leaf_glob_operand};
#[path = "listing_words.rs"]
mod words;
pub(super) use words::literal_words;
pub(super) use words::quoted_words;

enum Operand {
    Plain,
    QuotedLiteral,
    Glob,
}

fn classify_operands(text: &str, arguments: &[String]) -> Option<Vec<Operand>> {
    let words = quoted_words(text)?;
    let (_, rest) = words.split_first()?;
    if rest.len() != arguments.len()
        || rest
            .iter()
            .zip(arguments)
            .any(|(word, argument)| word.value != *argument)
    {
        return None;
    }
    rest.iter()
        .map(|word| match (word.unquoted_glob, word.quoted_glob) {
            (false, false) => Some(Operand::Plain),
            (false, true) => Some(Operand::QuotedLiteral),
            (true, false) => Some(Operand::Glob),
            (true, true) => None,
        })
        .collect()
}

/// `absent_recursive` says whether a missing operand stays missing while the
/// listing runs: no peer segment may create a file, directory or link at that
/// name, because a recursive listing walks whatever appears there.
pub(super) fn safe_listing_segment(
    text: &str,
    arguments: &[String],
    context: super::PathContext<'_>,
    absent_recursive: bool,
) -> bool {
    let recursive = arguments.iter().any(|argument| is_recursive_flag(argument));
    let lists_hidden = arguments
        .iter()
        .any(|argument| lists_hidden_entries(argument));
    if !recursive
        && !arguments
            .iter()
            .any(|argument| !argument.starts_with('-') && argument.contains(['*', '?', '[']))
    {
        return safe_reads::safe_listing_arguments(arguments, context);
    }
    if arguments.iter().any(|argument| follows_links(argument)) && recursive {
        return false;
    }
    // Without a trustworthy quote map every glob character counts as unquoted.
    let kinds = classify_operands(text, arguments);
    // `nullglob` removes an unmatched bracket operand. A remaining plain,
    // quoted, or matched operand is what the shell actually lists.
    let mut surviving = 0_usize;
    let mut options_done = false;
    for (index, argument) in arguments.iter().enumerate() {
        if argument == "-" {
            return false;
        }
        // Only the first `--` ends the options; a second one names a file.
        if !options_done && argument == "--" {
            options_done = true;
            continue;
        }
        // After `--`, a dash-prefixed word is an operand, as in
        // `ls -la -- -private` or `ls -la -- --`. Skipping it would list that directory
        // without the listing check.
        if !options_done && argument.starts_with('-') {
            continue;
        }
        let kind = match &kinds {
            Some(kinds) => &kinds[index],
            None if argument.contains(['*', '?', '[']) => &Operand::Glob,
            None => &Operand::Plain,
        };
        let allowed = match kind {
            // A name that is not there holds no tree to walk, so a recursive
            // listing of it prints the same error a plain `ls` does. A `~` is
            // expanded by the shell from its own `HOME`, which this screen
            // reads as the declared home, so a walk is admitted under it only
            // once `shell_home_matches` says the two name one directory.
            Operand::Plain if recursive => {
                surviving += 1;
                search::safe_recursive_listing_target(argument, context, lists_hidden)
                    || (absent_recursive
                        && (!argument.starts_with('~') || context.shell_home_matches)
                        && absent_name_operand(argument, context))
            }
            // A listing without a glob admits a name that is not there, because
            // the shell prints an error and nothing else. One glob beside it
            // does not change what that name prints, so it keeps the same
            // admission: `ls pkg/bun.lock* pkg/package-lock.json` is how an
            // agent asks which lockfile a project keeps.
            Operand::Plain => {
                surviving += 1;
                safe_reads::bounded_read_target(argument, context.home_dir, context.cwd, true)
                    || absent_name_operand(argument, context)
            }
            Operand::QuotedLiteral => {
                surviving += 1;
                search::safe_literal_bracket_tree(argument, context, recursive)
                    || (!recursive
                        && search::safe_literal_bracket_listing_target(argument, context))
            }
            Operand::Glob if search::safe_glob_operand(argument, context, recursive) => {
                surviving += 1;
                true
            }
            Operand::Glob => {
                search::safe_unmatched_listing_glob_operand(argument, context, recursive)
                    || (!recursive && leaf_glob_operand(argument, context))
                    || (!recursive
                        && glob_matches::lists_like_its_matches(argument, arguments, context))
                    || (!recursive
                        && search::safe_literal_bracket_listing_target(argument, context))
                    || shared_root_glob::link_free_shared_root_glob(argument, arguments, context)
            }
        };
        if !allowed || !search::listable_spelling(argument, context, recursive, kinds.is_some()) {
            return false;
        }
    }
    // A recursive listing walks the working directory only when no operand
    // survives. An unmatched bracket beside a real operand does not.
    surviving > 0 || !recursive || search::safe_recursive_listing_target(".", context, lists_hidden)
}

/// A glob that a program prints instead of listing, as in `echo src/*`. The
/// shell hands it the names a non-recursive `ls` of the same pattern prints, so
/// the word takes that listing's proof.
pub(super) fn listable_glob(value: &str, context: super::PathContext<'_>) -> bool {
    search::safe_glob_operand(value, context, false)
        || search::safe_unmatched_listing_glob_operand(value, context, false)
        || leaf_glob_operand(value, context)
}

/// A file-test operand the shell may hand over as a pattern, as in a loop
/// guard `[ -f tests/*.py ]`. The test reports one bit about whatever word
/// arrives: the literal spelling when nothing matches, or a match. So the
/// literal spelling must name nothing, which keeps a file called
/// `tests/[ab].py` from standing in for the pattern, and every match must clear
/// the read proof `cat` needs or, for the version directories a loop guard
/// such as `[ -d ~/.nvm/versions/node/*/lib/node_modules ]` names, the proof
/// `ls` of those matches needs, or the proof `echo` of the pattern needs,
/// since printing the names says more than one bit about each, or the
/// pattern must match nothing. A quoted
/// `~` stays literal and names `./~`, so a home spelling also needs the
/// working directory to hold no `~` entry.
pub(super) fn tested_glob_operand(value: &str, context: super::PathContext<'_>) -> bool {
    value.contains(['*', '?', '['])
        && (!value.starts_with('~') || no_literal_home_entry(context))
        && expanded_path(value, context).is_some_and(|path| {
            std::fs::symlink_metadata(path)
                .is_err_and(|error| absent(&error) || unnameable_pattern(value, &error))
        })
        && (safe_reads::glob_file_matches(value, context).is_some()
            || safe_reads::directory_glob_file_matches(value, context).is_some()
            || ((!value.starts_with('~') || context.shell_home_matches)
                && (glob_matches::lists_like_its_matches(value, &[], context)
                    || listable_glob(value, context)))
            || search::safe_unmatched_glob_operand(value, context, false))
}

/// `ls` of a path that does not exist prints only an error. Agents probe for
/// optional directories this way (`ls ~/work/scripts 2>/dev/null`). The
/// nearest existing ancestor must be a directory a listing may name, and the
/// path must clear the sensitive screens, so the probe cannot spell a
/// credential location.
pub(super) fn absent_listing_operand(value: &str, context: super::PathContext<'_>) -> bool {
    absent_operand(value, context, false)
}

/// The same probe by a command that only ever prints names, as `ls` does. It
/// may also name a language tool's folder (`.venv`), which a search may not:
/// one that opens files would read whatever is there by the time it runs.
pub(super) fn absent_name_operand(value: &str, context: super::PathContext<'_>) -> bool {
    absent_operand(value, context, true)
}

fn absent_operand(value: &str, context: super::PathContext<'_>, names_only: bool) -> bool {
    if value.is_empty()
        || value.len() > 4096
        || value.starts_with('-')
        || value.contains(|c: char| {
            // Windows spells the home path with `\`, so there it is a separator.
            (c == '\\' && !cfg!(windows))
                || [
                    '$', '`', '|', ';', '&', '<', '>', '\n', '\r', '\0', '*', '?', '[', ']', '{',
                    '}',
                ]
                .contains(&c)
        })
        || !parent_steps_lead(value)
        || super::sensitive_read_path_argument(value)
        || !safe_reads::verified_path_context(context.home_dir, context.cwd)
    {
        return false;
    }
    let Some(expanded) = expanded_path(value, context) else {
        return false;
    };
    if !std::fs::symlink_metadata(&expanded).is_err_and(|error| absent(&error)) {
        return false;
    }
    let mut missing: Vec<&std::ffi::OsStr> = Vec::new();
    for ancestor in expanded.ancestors() {
        match std::fs::symlink_metadata(ancestor) {
            Ok(_) => {
                let private_temporary =
                    super::listing_temporary::private_temporary_ancestor(ancestor, context);
                let (home, cwd) = (context.home_dir, context.cwd);
                // A name that is not there prints `No such file or
                // directory` and nothing else, so what the probe may spell
                // is whatever a listing of the same path would be allowed to
                // print if it did exist. A plain name is one, with the `.git`
                // marker an agent probes for and a repository's `.github`
                // beside it; so is a tool's own directory in the home
                // directory, which a present-path listing already allows and
                // an absent one used to refuse, reporting by the
                // disagreement whether the tool was set up; and a hidden
                // name inside a repository, as `.next` before the first
                // build, under the same screens as its listing. `~/.aws`,
                // `~/.config/gh` and the other stores stay refused, because
                // the answer to a probe for one of them is itself the
                // account it keeps.
                let spelled = missing.iter().enumerate().all(|(index, part)| {
                    let name = part.to_string_lossy();
                    !name.starts_with('.') || (index == 0 && name == ".git") || name == ".github"
                }) || hidden_listing::absent_home_hidden_tool_path(
                    &expanded, ancestor, home,
                ) || hidden_listing::absent_repository_hidden_path(
                    &expanded, ancestor, home, cwd, names_only,
                ) || private_temporary
                    || super::listing_temporary::absent_shared_temporary_leaf(
                        &expanded, ancestor, &missing,
                    );
                // A missing name below a tool's own directory in the home
                // directory (`lib` below `~/.nvm/versions/node/v24.9.0`).
                let home_tool_ancestor = hidden_listing::absent_below_home_tool_directory(
                    &expanded, ancestor, home, cwd,
                );
                // The owner's private temporary root itself (`$TMPDIR`) sits
                // in a location the listing screens deny, but nobody else can
                // put an entry there, so a missing name below it is enough.
                return !missing.is_empty()
                    && spelled
                    && (private_temporary
                        || listable_ancestor(ancestor, context)
                        || home_tool_ancestor);
            }
            Err(error) if absent(&error) => {
                let Some(name) = ancestor.file_name() else {
                    return false;
                };
                missing.push(name);
            }
            Err(_) => return false,
        }
    }
    false
}

/// Whether a lookup failed because the path is not there. A path that runs
/// through a regular file, as `<worktree>/.git/index.lock` does where `.git`
/// is a linked worktree's gitfile, fails with `Not a directory` and prints
/// that error and nothing else, the same as a missing name. The walk still
/// judges that file as the nearest existing ancestor.
fn absent(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// Windows refuses `*` and `?` in any file name, so a pattern holding one
/// cannot name an entry there. The lookup then fails with an invalid-name
/// error instead of not-found; that is the same proof that no literal entry
/// stands in for the pattern. `[` is a legal Windows name character, so a
/// pattern whose only wildcard is a bracket class still needs not-found.
fn unnameable_pattern(value: &str, error: &std::io::Error) -> bool {
    cfg!(windows)
        && value.contains(['*', '?'])
        && error.kind() == std::io::ErrorKind::InvalidFilename
}

/// The path an operand names, with `~` and a relative cwd resolved.
///
/// A `~` is expanded here from the declared `home_dir`, which is the home the
/// shell reports; where a caller needs the two to be one directory it screens
/// `shell_home_matches` itself before admitting the operand.
/// True when the working directory holds no entry named `~`.
fn no_literal_home_entry(context: super::PathContext<'_>) -> bool {
    expanded_path("./~", context)
        .filter(|path| path.is_absolute())
        .is_some_and(|path| std::fs::symlink_metadata(path).is_err_and(|error| absent(&error)))
}

fn expanded_path(value: &str, context: super::PathContext<'_>) -> Option<std::path::PathBuf> {
    if value.starts_with('~') {
        super::read_paths::expand_home_read_path(value, context.home_dir)
            .map(std::path::PathBuf::from)
    } else if let Some(mapped) = git_bash_temporary_path(value, context) {
        Some(mapped)
    } else if std::path::Path::new(value).is_absolute() {
        Some(std::path::PathBuf::from(value))
    } else {
        let cwd = context.cwd.map(|cwd| {
            super::read_paths::expand_home_read_path(cwd, context.home_dir)
                .unwrap_or_else(|| cwd.to_owned())
        })?;
        Some(std::path::Path::new(&cwd).join(value))
    }
}

/// Git Bash mounts the user's temporary folder as `/tmp`, so on Windows a
/// path spelled `/tmp/...` names a place below `<home>\AppData\Local\Temp`.
/// Without that mapping the path reads as drive-relative (`C:\tmp\...`), a
/// folder no shell uses. The mapping holds only while the user's own `TEMP`
/// or `TMP` is that folder, so a shell whose `/tmp` is somewhere else keeps
/// its review. Elsewhere `/tmp` is already a real path.
#[cfg(windows)]
fn git_bash_temporary_path(
    value: &str,
    context: super::PathContext<'_>,
) -> Option<std::path::PathBuf> {
    let rest = value.strip_prefix("/tmp")?;
    if !(rest.is_empty() || rest.starts_with('/')) {
        return None;
    }
    let root = std::path::Path::new(context.home_dir?)
        .join("AppData")
        .join("Local")
        .join("Temp");
    let canonical_root = std::fs::canonicalize(&root).ok()?;
    let mounted = ["TEMP", "TMP"].iter().all(|name| {
        std::env::var_os(name).is_some_and(|spelled| {
            std::fs::canonicalize(spelled).is_ok_and(|temporary| temporary == canonical_root)
        })
    });
    if !mounted {
        return None;
    }
    let mut mapped = root;
    for part in rest.split('/').filter(|part| !part.is_empty()) {
        if matches!(part, "." | "..") {
            return None;
        }
        mapped.push(part);
    }
    Some(mapped)
}

#[cfg(not(windows))]
fn git_bash_temporary_path(
    _value: &str,
    _context: super::PathContext<'_>,
) -> Option<std::path::PathBuf> {
    None
}

/// `..` may only lead a relative operand (`../sibling/missing`). A parent
/// step after any other name, or behind a rooted or `~` spelling, is refused.
fn parent_steps_lead(value: &str) -> bool {
    value
        .split(['/', '\\'])
        .skip_while(|part| *part == "..")
        .all(|part| part != "..")
}

/// The nearest existing ancestor must be a directory a listing may name. The
/// kernel resolves `..` physically, so a spelling with parent steps is judged
/// by its canonical directory, never by its lexical text. A hidden directory
/// of a repository counts too; see `absent_probe_hidden_ancestor`.
fn listable_ancestor(ancestor: &std::path::Path, context: super::PathContext<'_>) -> bool {
    let parent_steps = ancestor
        .components()
        .any(|component| component == std::path::Component::ParentDir);
    let resolved = if parent_steps {
        match std::fs::canonicalize(ancestor) {
            Ok(canonical) if canonical.is_dir() => canonical,
            _ => return false,
        }
    } else {
        ancestor.to_path_buf()
    };
    resolved.to_str().is_some_and(|parent| {
        safe_reads::bounded_read_target(parent, context.home_dir, context.cwd, true)
            || (!parent_steps && search::skill_listing_root(parent, context, false))
            || (!parent_steps
                && super::read_paths::absent_probe_hidden_ancestor(
                    parent,
                    context.home_dir,
                    context.cwd,
                ))
    })
}

pub(super) fn is_recursive_flag(argument: &str) -> bool {
    // GNU getopt accepts any unambiguous prefix (`--rec`), so treat them all as recursive.
    argument.strip_prefix("--").is_some_and(|name| {
        name.len() >= 2 && "recursive".starts_with(name.split('=').next().unwrap_or(name))
    }) || (argument.starts_with('-') && !argument.starts_with("--") && argument.contains('R'))
        || (crate::powershell_reads::windows_powershell_host() && powershell_recursion(argument))
}

/// On Windows `ls` can be PowerShell's Get-ChildItem. `-s` is the documented
/// alias of `-Recurse`. Any other case-insensitive prefix of `-Recurse` or
/// `-Depth` (`-rec`, `-depth:2`) is recursive too.
fn powershell_recursion(argument: &str) -> bool {
    let Some(name) = argument
        .strip_prefix('-')
        .filter(|name| !name.starts_with('-'))
    else {
        return false;
    };
    let name = name.split(':').next().unwrap_or(name).to_ascii_lowercase();
    // `s` is Get-ChildItem's documented alias for `-Recurse`.
    name == "s" || (name.len() >= 2 && ("recurse".starts_with(&name) || "depth".starts_with(&name)))
}

/// `ls` prints a hidden entry only when asked for one. Without `-a`, `-A`,
/// `-f` or their long spellings it neither prints a hidden name nor descends
/// into a hidden directory, so nothing hidden below the root reaches its
/// output.
fn lists_hidden_entries(argument: &str) -> bool {
    if let Some(name) = argument.strip_prefix("--") {
        let name = name.split('=').next().unwrap_or(name);
        return !name.is_empty() && ("all".starts_with(name) || "almost-all".starts_with(name));
    }
    if crate::powershell_reads::windows_powershell_host() && powershell_hidden(argument) {
        return true;
    }
    // GNU `ls -f` is `-aU`: it prints hidden names and descends into hidden
    // directories, so it asks for the same reach `-a` does.
    argument.starts_with('-')
        && argument
            .chars()
            .skip(1)
            .any(|flag| flag == 'a' || flag == 'A' || flag == 'f')
}

/// On Windows `ls` can be PowerShell's Get-ChildItem, where `-Force` is what
/// lists a hidden entry. Any case-insensitive prefix of it counts.
fn powershell_hidden(argument: &str) -> bool {
    argument
        .strip_prefix('-')
        .filter(|name| !name.starts_with('-'))
        .is_some_and(|name| {
            let name = name.split(':').next().unwrap_or(name).to_ascii_lowercase();
            !name.is_empty() && "force".starts_with(name.as_str())
        })
}

pub(super) fn follows_links(argument: &str) -> bool {
    matches!(
        argument,
        "--dereference"
            | "--dereference-command-line"
            | "--dereference-command-line-symlink-to-dir"
    ) || (argument.starts_with('-') && !argument.starts_with("--") && argument.contains(['L', 'H']))
}

#[cfg(test)]
#[path = "listing_reads_tests.rs"]
mod tests;

#[cfg(all(test, windows))]
#[path = "listing_reads_windows_tests.rs"]
mod windows_tests;
