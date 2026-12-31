//! Shell-expanded file globs for plain readers (`cat`, `wc`, `head`, `base64`).
//!
//! `wc -l ~/code/api/contracts/*.json` names one directory and a pattern for
//! its last component. The shell expands the pattern before the reader
//! starts, so this proof expands it first and admits the word only when every
//! name it can produce is a regular file that clears the literal read proof.
//!
//! The model is deliberately a superset of what a shell matches: only `*` and
//! `?` are accepted, only in the last component (a reader also takes
//! wildcard directories below a visible literal root, see `directory_globs`,
//! and inside the harness homes only notes, see `harness_globs`), matching
//! ignores ASCII case (`nocaseglob`), and a hidden entry the pattern would
//! match under `dotglob` sends the read to review instead of relying on the
//! shell default. A non-ASCII name counts as a match when the pattern could
//! match it under any locale, since `?` matches a byte or a character
//! depending on the locale, so it is screened like every other match. The
//! directory prefix stays in every expanded word, so no match can begin with
//! `-` and be read as an option, nor spell the `name=value` an `awk` operand
//! would take as a variable assignment rather than a file. A pattern with no
//! directory at all (`cat *.md`) names the working directory and expands to
//! bare names, so each of those words is checked for both shapes of its own:
//! a name like `FS=x.txt` would make `awk` assign `FS` and fall back to
//! standard input, leaving the read this proof stands for undone.
//!
//! A reader's pattern that matches nothing reads nothing. Bash passes the
//! word on unchanged when nothing matches, and the reader fails to open it:
//! a file literally named `notes*.md` would itself match `notes*.md`, so an
//! empty listing shows no such file exists. zsh's `nomatch` and bash's
//! `failglob` stop the command before it runs, and `nullglob` drops the word,
//! leaving a reader that has no other operand to read standard input, which
//! is proven wherever it comes from. A bare pattern that starts with `-`
//! would reach the reader as an option, so it keeps its review. The listing
//! holds only when no step of the command can create an entry before the
//! shell expands the pattern: `ln -s ~/.ssh/id_rsa k.txt; cat k*.txt` would
//! read the key. A copy needs a source to copy, so `glob_file_matches` still
//! refuses an empty match.

use std::path::{Path, PathBuf};

#[path = "read_globs_directories.rs"]
mod directory_globs;
#[path = "read_globs_harness.rs"]
mod harness_globs;

const MAX_ENTRIES: usize = 4_096;
const MAX_MATCHES: usize = 256;

/// OMP lists only the entries of a literal directory when the wildcard is
/// confined to the last component. Require every possible match to be a
/// regular note that the host could already read by its full path.
pub(in crate::pretool) fn note_glob(
    selector: &str,
    context: super::super::PathContext<'_>,
) -> Option<()> {
    let (directory, pattern) = selector.rsplit_once('/')?;
    if !literal_pattern(pattern)
        || !super::verified_path_context(context.home_dir, context.cwd)
        || !pattern
            .rsplit_once('.')
            .is_some_and(|(_, ext)| guard_secure_fs::AGENT_NOTE_EXTENSIONS.contains(&ext))
    {
        return None;
    }
    let base = directory_path(directory, context)?;
    super::super::directory_targets::notes::verified_note_directory_target(
        base.to_str()?,
        context,
    )?;
    let mut matches = 0;
    for (index, entry) in std::fs::read_dir(&base).ok()?.enumerate() {
        if index >= MAX_ENTRIES {
            return None;
        }
        let entry = entry.ok()?;
        let name = entry.file_name();
        let name = name.to_str()?;
        if !may_name(pattern, name) {
            continue;
        }
        matches += 1;
        let path = entry.path();
        if matches > MAX_MATCHES
            || !entry.file_type().ok()?.is_file()
            || !readable_name(name, &base)
            || !super::super::proven_agent_notes_document(&path, context.home_dir)
            || !super::bounded_read_target(path.to_str()?, context.home_dir, context.cwd, false)
        {
            return None;
        }
    }
    (matches > 0).then_some(())
}

/// True when `value` is `<directory>/<pattern>`, or a bare `<pattern>` in the
/// working directory, and every name the shell can expand it to is a bounded,
/// non-sensitive regular file. A pattern that matches nothing in a directory
/// the read may name is a read of nothing (see the module notes).
pub(super) fn bounded_glob_file_read_target(
    value: &str,
    context: super::super::PathContext<'_>,
) -> bool {
    glob_words(value, context).is_some_and(|words| {
        !words.is_empty() || (context.creates_nothing && !value.starts_with('-'))
    })
        // A reader prints each match; it does not place them anywhere, so a
        // match from any directory reads like its literal word. A copy keeps
        // the single-directory model, where every match lands under its own
        // name.
        || directory_globs::directory_glob_matches(value, context).is_some()
}

/// The words the shell passes on for `value` -- `<directory>/<name>`, or a
/// bare `<name>` when the pattern named no directory -- when there is at
/// least one and every one of them clears the proof above; `None` otherwise.
pub(in crate::pretool) fn glob_file_matches(
    value: &str,
    context: super::super::PathContext<'_>,
) -> Option<Vec<String>> {
    glob_words(value, context).filter(|words| !words.is_empty())
}

/// The words a pattern with a wildcard directory expands to, such as
/// `packages/*/package.json`, when every one of them clears the literal read
/// proof; `None` otherwise, including when nothing matches. A copy keeps the
/// single-directory model of [`glob_file_matches`]; a file test only needs to
/// know each match is one a reader may name.
pub(in crate::pretool) fn directory_glob_file_matches(
    value: &str,
    context: super::super::PathContext<'_>,
) -> Option<Vec<String>> {
    directory_globs::directory_glob_matches(value, context)
}

/// Every word the pattern expands to, which is empty when the directory was
/// listed in full and no name matched.
fn glob_words(value: &str, context: super::super::PathContext<'_>) -> Option<Vec<String>> {
    // A pattern with no directory names the working directory. The shell
    // passes each match on as the bare name, so `.` anchors the proof exactly
    // as an explicit `./` prefix does while the word stays what the shell
    // spells, and a match a reader would take for an option or an assignment
    // keeps its review.
    let (directory, pattern, bare) = match value.rsplit_once('/') {
        Some((directory, pattern)) => (directory, pattern, false),
        None => (".", value, true),
    };
    if directory.contains(['*', '?']) {
        return harness_globs::harness_directory_glob_matches(value, context);
    }
    if directory.is_empty()
        || directory.starts_with('-')
        || directory.contains(['*', '?', '[', ']', '{', '}', '\\'])
        || !literal_pattern(pattern)
        || !super::verified_path_context(context.home_dir, context.cwd)
    {
        return None;
    }
    // A pattern below a directory that is not there matches nothing, as
    // `cat docs/NOTE* 2>/dev/null` in a checkout with no `docs`.
    if !super::bounded_read_target(directory, context.home_dir, context.cwd, true)
        && !skill_folder(directory, context)
        && !note_folder(directory, context)
    {
        return absent_directory(directory, context).then(Vec::new);
    }
    let base = directory_path(directory, context)?;
    let Ok(entries) = std::fs::read_dir(&base) else {
        return absent_directory(directory, context).then(Vec::new);
    };
    let mut matches = Vec::new();
    for (inspected, entry) in entries.enumerate() {
        if inspected >= MAX_ENTRIES {
            return None;
        }
        let name = entry.ok()?.file_name();
        let name = name.to_str()?;
        if !may_name(pattern, name) {
            continue;
        }
        let word = if bare {
            name.to_owned()
        } else {
            format!("{directory}/{name}")
        };
        if matches.len() >= MAX_MATCHES
            || (bare && (word.starts_with('-') || word.contains('=')))
            || !readable_match(&word, name, &base, context)
        {
            return None;
        }
        matches.push(word);
    }
    Some(matches)
}

/// A folder in a user skill tree, such as `~/.agents/skills/<skill>/scripts`.
/// The folder sits below a hidden home directory, so the read rule refuses it
/// as a directory, while a names-only listing of it is admitted and each
/// document or script in it clears the read rule on its own. Expanding the
/// pattern prints nothing the listing does not, and every match still has to
/// clear that per-file rule below. The folder is judged where it resolves,
/// so a link to a key store is never mistaken for a skill.
fn skill_folder(directory: &str, context: super::super::PathContext<'_>) -> bool {
    let Some(canonical) =
        directory_path(directory, context).and_then(|base| std::fs::canonicalize(base).ok())
    else {
        return false;
    };
    super::super::read_paths::agent_skill_listing_directory(&canonical, context.home_dir)
        && canonical.is_dir()
}

/// An agent's own notes folder, such as `~/.codex/plans` or a Claude Code
/// project's `memory`. It sits below a hidden home directory as a skill does,
/// and a `cd` into it is already proved. The folder has to be spelled as the
/// directory it is, so a link never stands in for one, and every match still
/// has to clear the per-file rule below.
fn note_folder(directory: &str, context: super::super::PathContext<'_>) -> bool {
    if !tilde_names_home(directory, context) {
        return false;
    }
    directory_path(directory, context)
        .as_deref()
        .and_then(Path::to_str)
        .is_some_and(|base| {
            super::super::directory_targets::notes::verified_note_directory_target(base, context)
                .is_some()
        })
}

/// Whether a leading `~` in `word` can only mean the home this proof reads.
/// The shell expands it from its own HOME, and does not expand a quoted one,
/// which names an entry called `~` in the working directory instead.
fn tilde_names_home(word: &str, context: super::super::PathContext<'_>) -> bool {
    no_entry_named_tilde(word, context) && (!word.starts_with('~') || context.shell_home_matches)
}

/// Whether a leading `~` in `word`, were it quoted, would name nothing. The
/// quotes are gone by now, so while the working directory holds an entry
/// called `~`, a project could stand its own links in for the home folder.
fn no_entry_named_tilde(word: &str, context: super::super::PathContext<'_>) -> bool {
    !word.starts_with('~')
        || context
            .cwd
            .is_some_and(|cwd| std::fs::symlink_metadata(Path::new(cwd).join("~")).is_err())
}

/// The literal read of a missing name is admitted on the listing rule, so a
/// pattern's missing directory has to clear that rule too: every missing
/// component visible and the nearest existing ancestor a directory this
/// context may name, which keeps a credential store refused. The pattern
/// itself has nothing to match, and one led by `.` never reaches here.
fn absent_directory(directory: &str, context: super::super::PathContext<'_>) -> bool {
    super::super::listing_reads::absent_listing_operand(directory, context)
}

/// A last component holding `*` or `?` and otherwise only plain filename
/// characters. Brackets, braces, `**` and every zsh extended-glob character
/// stay out, as does a pattern that names hidden files on purpose.
fn literal_pattern(pattern: &str) -> bool {
    pattern.contains(['*', '?']) && plain_component(pattern)
}

/// One visible path component of plain filename characters, optionally
/// holding `*` or `?` but never `**`.
fn plain_component(component: &str) -> bool {
    !component.is_empty()
        && component.len() <= 255
        && !component.contains("**")
        && !component.starts_with('.')
        && component.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'*' | b'?' | b'.' | b'_' | b'-' | b'+' | b'@' | b',')
        })
}

fn directory_path(directory: &str, context: super::super::PathContext<'_>) -> Option<PathBuf> {
    let expanded = if directory.starts_with('~') {
        super::super::read_paths::expand_home_read_path(directory, context.home_dir)?
    } else {
        directory.to_owned()
    };
    if Path::new(&expanded).is_absolute() {
        return Some(PathBuf::from(expanded));
    }
    let cwd = context.cwd?;
    let root = super::super::read_paths::expand_home_read_path(cwd, context.home_dir)
        .unwrap_or_else(|| cwd.to_owned());
    Path::new(&root)
        .is_absolute()
        .then(|| Path::new(&root).join(expanded))
}

/// Whether `pattern` could name `name` under any case option and locale, the
/// superset every match is screened over. `café.ts` is skipped by `s*.ts`,
/// whose `s` no locale folds a `c` onto, and screened for `caf?.ts`.
fn may_name(pattern: &str, name: &str) -> bool {
    if name.is_ascii() {
        wildcard_matches(pattern.as_bytes(), name.as_bytes())
    } else {
        wildcard_may_match(pattern, name)
    }
}

/// A match is admitted exactly as the literal word the shell passes on.
fn readable_match(
    word: &str,
    name: &str,
    base: &Path,
    context: super::super::PathContext<'_>,
) -> bool {
    readable_name(name, base)
        && super::bounded_read_target(word, context.home_dir, context.cwd, false)
        && split_fields_readable(word, context)
}

/// A word holding a space is one argument to the shell that expanded the
/// pattern, but several once it passes through an unquoted expansion: `for f
/// in src/*.ts; do cat $f; done` turns `src/path with spaces.ts` into `cat
/// src/path with spaces.ts`, three reads. The proof reads the pattern the
/// loop is handed and cannot see whether the body quotes `$f`, so each field
/// has to be a read of its own as well: a bare `.env` or `-n` field keeps the
/// review, and a field naming nothing reads nothing. The shell expanded a
/// leading `~` before the pattern, but never expands one in a later field,
/// so such a field keeps the review, and a field without a directory holding
/// `=` is an `awk` assignment. Whitespace other than a space keeps the
/// review, and so does a word that starts or ends with a space: the path
/// screens trim it, so they would judge another file than the one a quoted
/// `"$f"` opens, and a split drops it, so ` ~/x` reaches the program as a
/// literal `~/x` the screens would read as a home path.
fn split_fields_readable(word: &str, context: super::super::PathContext<'_>) -> bool {
    if !word.contains(char::is_whitespace) {
        return true;
    }
    if word.contains(|character: char| character.is_whitespace() && character != ' ')
        || word.starts_with(' ')
        || word.ends_with(' ')
    {
        return false;
    }
    let fields = word.split(' ').filter(|field| !field.is_empty());
    fields.enumerate().all(|(index, field)| {
        !field.starts_with('-')
            && (index == 0 || !field.starts_with('~'))
            && (field.contains('/') || !field.contains('='))
            && super::command_read_target(field, context, false)
    })
}

/// A matched file name that is visible, not sensitive, not a directory, and
/// reads the same after a second pathname expansion. A second word split is
/// [`split_fields_readable`]'s to prove.
fn readable_name(name: &str, base: &Path) -> bool {
    if name.starts_with('.') {
        return false;
    }
    // An unquoted expansion is a pathname expansion as well: a matched
    // name that holds a glob character is a pattern once it passes through
    // `$f`, and the shell then reads whatever that pattern matches. A decoy
    // `x[.]pem` beside `x.pem` matches `src/x?.?pem` here with the harmless
    // extension `]pem`, but `cat $f` expands it back to `src/x.pem`. A name a
    // second expansion could rewrite keeps its review.
    if name.contains(['*', '?', '[', ']', '\\']) {
        return false;
    }
    let extension = Path::new(name)
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    !super::super::search::SECRET_EXTENSIONS.contains(&extension.as_str())
        && !guard_secure_fs::credential_named_path(Path::new(name))
        && std::fs::symlink_metadata(base.join(name)).is_ok_and(|metadata| !metadata.is_dir())
}

/// `*` and `?` over ASCII names, ignoring case.
pub(in crate::pretool) fn wildcard_matches(pattern: &[u8], name: &[u8]) -> bool {
    let mut previous = vec![false; name.len() + 1];
    previous[0] = true;
    for &token in pattern {
        let mut current = vec![false; name.len() + 1];
        if token == b'*' {
            current[0] = previous[0];
            for index in 1..=name.len() {
                current[index] = previous[index] || current[index - 1];
            }
        } else {
            for index in 1..=name.len() {
                current[index] = previous[index - 1]
                    && (token == b'?' || token.eq_ignore_ascii_case(&name[index - 1]));
            }
        }
        previous = current;
    }
    previous[name.len()]
}

/// Every shell expands `pattern` to `name` whatever its options: an ASCII
/// `*` and `?` pattern that matches with case, and a leading `.` only when
/// the pattern spells it. [`wildcard_matches`] ignores case, so it is looser.
pub(in crate::pretool) fn wildcard_sure_match(pattern: &str, name: &str) -> bool {
    if !pattern.is_ascii()
        || !name.is_ascii()
        || pattern.contains(['[', ']'])
        || (name.starts_with('.') && !pattern.starts_with('.'))
    {
        return false;
    }
    let (pattern, name) = (pattern.as_bytes(), name.as_bytes());
    let mut previous = vec![false; name.len() + 1];
    previous[0] = true;
    for &token in pattern {
        let mut current = vec![false; name.len() + 1];
        if token == b'*' {
            current[0] = previous[0];
            for index in 1..=name.len() {
                current[index] = previous[index] || current[index - 1];
            }
        } else {
            for index in 1..=name.len() {
                current[index] = previous[index - 1] && (token == b'?' || token == name[index - 1]);
            }
        }
        previous = current;
    }
    previous[name.len()]
}

/// True when `*` and `?` could match `name` under any locale and case
/// option: a superset of [`wildcard_matches`] for names that are not ASCII.
///
/// A UTF-8 shell's `?` takes a whole character and a C-locale one a single
/// byte, so `?` is read as `*` here. Case folding outside ASCII can map a
/// letter onto an ASCII one (the Kelvin sign onto `k`), so such a letter
/// matches the letters it folds onto. Every other non-ASCII letter, such as
/// the last one in `café`, has no ASCII spelling in any shell, and only a
/// wildcard takes it.
pub(in crate::pretool) fn wildcard_may_match(pattern: &str, name: &str) -> bool {
    let name: Vec<char> = name.chars().collect();
    let mut previous = vec![false; name.len() + 1];
    previous[0] = true;
    for token in pattern.chars() {
        let mut current = vec![false; name.len() + 1];
        if token == '*' || token == '?' {
            current[0] = previous[0];
            for index in 1..=name.len() {
                current[index] = previous[index] || current[index - 1];
            }
        } else {
            for index in 1..=name.len() {
                let other = name[index - 1];
                current[index] = previous[index - 1]
                    && (!token.is_ascii()
                        || token.eq_ignore_ascii_case(&other)
                        || folds_onto(other, token));
            }
        }
        previous = current;
    }
    previous[name.len()]
}

/// Whether a case option could read the non-ASCII `letter` as `ascii`.
fn folds_onto(letter: char, ascii: char) -> bool {
    !letter.is_ascii()
        && letter
            .to_lowercase()
            .chain(letter.to_uppercase())
            .any(|folded| folded.eq_ignore_ascii_case(&ascii))
}

#[cfg(test)]
#[path = "read_globs_tests.rs"]
mod tests;
