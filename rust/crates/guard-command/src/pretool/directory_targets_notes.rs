//! A `cd` into an agent's own notes directory, proved for read-only steps.
//!
//! An agent that keeps plans and memory notes under the user home often
//! enters that directory before reading a note: `cd ~/.codex/plans && sed -n
//! 1,40p plan.md`. The direct read of the same note is already allowed, but
//! the hidden home component kept the `cd` from being proved, so the two
//! spellings of one read did not answer alike. Every read after the `cd`
//! still clears its own operand proof, so `cat ../auth.json` or a recursive
//! search of the parent stays under review.
//!
//! Write, Git write and contained-run routes keep `verified_cwd_target` and
//! never reach this proof.

use std::path::{Component, Path, PathBuf};

use crate::{CanonicalCommandV1, CommandSegmentV1};

#[path = "directory_targets_notes_search.rs"]
mod named_search;
#[path = "directory_targets_notes_operands.rs"]
mod operands;
#[path = "directory_targets_owner_chain.rs"]
mod owner_chain;
use crate::pretool::metadata_reads::inert_format;
use named_search::{direct_search_proven, named_search_files};
use operands::file_operands;
use owner_chain::{spelled_route_leaves_owner_chain, unresolved_operand_leaves_owner_chain};

/// The canonical directory of a leading `cd` into an agent notes directory,
/// or into a tool's own folder in the user home when every later step only
/// lists or prints.
///
/// `cd ~/.agents/skills/release-notes && cat SKILL.md` reads what `cat
/// ~/.agents/skills/release-notes/SKILL.md` reads, and each of those readers
/// is proved on the path it opens. A `grep` or `rg` of named files is proved
/// the same way, on the direct spelling of each file. Any other search, a Git
/// read or a program is judged by the folder it runs in, so it keeps the
/// review the direct form has.
pub(crate) fn verified_home_directory_target(
    model: &CanonicalCommandV1,
    value: &str,
    context: super::super::PathContext<'_>,
) -> Option<String> {
    verified_note_directory_target(value, context).or_else(|| {
        let steps = model.segments.get(1..)?;
        // A trailing `echo` report opens no file. It may follow the read with
        // `;`, and that separator does not run the read in the original folder.
        let reported =
            super::super::contained_wrapper::trailing_report_steps(model, &model.segments, 1);
        let steps = steps.get(..steps.len().saturating_sub(reported))?;
        let searches_files = |step: &CommandSegmentV1| {
            plain_step(step) && !prints_named_files(step) && named_search_files(step).is_some()
        };
        if steps.is_empty()
            || !steps
                .iter()
                .all(|step| prints_named_files(step) || searches_files(step))
        {
            return None;
        }
        // A `;` or `||` can run the later read in the original directory
        // when the `cd` fails. This fallback proves the read only in the
        // entered folder, so it covers a chain that runs there or not at all.
        if !success_only_chain(model, reported) {
            return None;
        }
        let directory = if let Some((directory, home)) = own_directory(value, context) {
            // `~/.claude/projects/<project>` itself holds session transcripts.
            // A folder beside the notes, such as `logs`, is not that folder.
            if claude_project_folder(&directory, &home) {
                return None;
            }
            // The shell enters whatever this path names when the command
            // runs. Only the home folder's owner may be able to replace it.
            if !owner_only_below_home(&directory, &home) {
                return None;
            }
            directory
        } else {
            linked_skill_folder(value, context)?
        };
        // The folder's own hidden prefix, as in `~/.config/tool`, is not a
        // hidden entry below it. A name that does not start at that folder
        // still keeps the raw scan, so `~/.ssh/id_ed25519` stays under review.
        let entered = home_operand(value, context)?;
        if steps
            .iter()
            .any(|step| names_hidden_entry(&directory, Path::new(&entered), step, context))
        {
            return None;
        }
        // A visible name can still open a hidden entry, as `public/notes.md`
        // does when `public` links to `.private`. The later read is then
        // judged from inside the entered folder, where that hidden document
        // can pass a screen its full path from the session does not.
        if steps.iter().any(|step| {
            resolves_outside_visible_names(&directory, Path::new(&entered), step, context)
        }) {
            return None;
        }
        if steps
            .iter()
            .any(|step| searches_files(step) && !direct_search_proven(step, &directory, context))
        {
            return None;
        }
        let directory = directory.to_str()?;
        super::super::read_paths::home_hidden_directory(directory, context.home_dir, context.cwd)
            .then(|| directory.to_owned())
    })
}

/// Whether `dir` is exactly `~/.claude/projects/<project>`, the folder that
/// holds a project's transcripts. A directory below it is not.
fn claude_project_folder(dir: &Path, home: &Path) -> bool {
    dir.strip_prefix(home.join(".claude").join("projects"))
        .is_ok_and(|relative| relative.components().count() == 1)
}

/// The folder a skill installer's one link names, as `~/.claude/skills/x`
/// links to `~/.agents/skills/x`. Only the home folder's owner can move it.
fn linked_skill_folder(value: &str, context: super::super::PathContext<'_>) -> Option<PathBuf> {
    let operand = home_operand(value, context)?;
    super::super::search::linked_home_skill_folder(Path::new(&operand), context.home_dir)
}

/// Whether a step names a hidden entry, such as `.private/notes.md` or
/// `.git/config`. Behind the `cd` that name is judged from inside the folder,
/// where it can pass screens its full path from the session does not.
///
/// A rooted operand may repeat the entered folder, including the link a skill
/// installer wrote. Only the components below that folder are hidden entries.
fn names_hidden_entry(
    directory: &Path,
    entered: &Path,
    step: &CommandSegmentV1,
    context: super::super::PathContext<'_>,
) -> bool {
    file_operands(step).any(|word| {
        // A missing `.%N` is a `stat` format, not a hidden file. An existing
        // name of that shape is checked with the other operands once the
        // entered folder is known.
        if step.executable.as_deref() == Some("stat") && inert_format(word) {
            return false;
        }
        let rooted = word.starts_with('~') || Path::new(word).is_absolute();
        if rooted {
            let Some(joined) = operand_path(directory, word, context) else {
                return true;
            };
            if let Some(relative) = remainder_below(&joined, directory, entered) {
                return hidden_component(&relative.to_string_lossy());
            }
        }
        hidden_component(word)
    })
}

/// The part of `path` below the entered folder, when the spelling starts at
/// that folder or at the link the `cd` named. The comparison stays lexical,
/// so a hidden component that `..` later leaves is still visible here.
fn remainder_below(path: &Path, directory: &Path, entered: &Path) -> Option<PathBuf> {
    [directory, entered].into_iter().find_map(|root| {
        path.strip_prefix(root)
            .ok()
            .map(|relative| relative.to_path_buf())
    })
}

fn hidden_component(word: &str) -> bool {
    word.split('/')
        .any(|part| part.starts_with('.') && part != "." && part != "..")
}

/// Whether a later file operand resolves to a hidden entry the spelling did
/// not name, or to a path outside the entered folder. A missing name is left
/// to the read proof: there is no file yet for a link to redirect.
fn resolves_outside_visible_names(
    directory: &Path,
    entered: &Path,
    step: &CommandSegmentV1,
    context: super::super::PathContext<'_>,
) -> bool {
    // Compare in the spelling `canonicalize` returns. On Windows that is the
    // `\\?\` form, while the directory proof keeps the ordinary drive path.
    let base = std::fs::canonicalize(directory).unwrap_or_else(|_| directory.to_path_buf());
    let home = context
        .home_dir
        .and_then(|home| std::fs::canonicalize(home).ok());
    file_operands(step).any(|word| {
        if word.contains(['*', '?', '[']) {
            return true;
        }
        let Some(joined) = operand_path(directory, word, context) else {
            return true;
        };
        // GNU `stat` looks up a format-shaped name in the working directory.
        // An absent name prints an error. An existing name, including a link
        // to a hidden file, is a real operand and takes the checks below.
        if step.executable.as_deref() == Some("stat") && inert_format(word) {
            if std::fs::symlink_metadata(&joined).is_err() {
                return false;
            }
            if word
                .split('/')
                .any(|part| part.starts_with('.') && part != "." && part != "..")
            {
                return true;
            }
        }
        // The `cd` may name a skill link, while `directory` is the folder
        // that link resolves to. A rooted operand repeats the link spelling.
        let route_base = if joined.starts_with(&base) {
            base.as_path()
        } else if joined.starts_with(entered) {
            entered
        } else {
            base.as_path()
        };
        let Ok(canonical) = std::fs::canonicalize(&joined) else {
            // A missing leaf still opens through every directory that exists
            // now. Someone who can write one of those directories can put a
            // link there before the shell reads it.
            return home.as_ref().is_none_or(|home| {
                unresolved_operand_leaves_owner_chain(route_base, &joined, home)
            });
        };
        let Ok(relative) = canonical.strip_prefix(&base) else {
            return true;
        };
        if relative.components().any(|component| {
            matches!(component, Component::Normal(name) if name.to_string_lossy().starts_with('.'))
        }) {
            return true;
        }
        // The resolved destination can sit in an owner-only folder while the
        // spelling passes through a folder someone else can change. Check the
        // route the shell will open, including each link target.
        home.as_ref()
            .is_none_or(|home| spelled_route_leaves_owner_chain(route_base, &joined, home))
    })
}

/// The path a file operand names. An unquoted `~/` spelling is the home
/// path the reader expands, not a name below the entered folder.
fn operand_path(
    directory: &Path,
    word: &str,
    context: super::super::PathContext<'_>,
) -> Option<PathBuf> {
    if word.starts_with('~') {
        if !context.shell_home_matches {
            return None;
        }
        let expanded = super::super::read_paths::expand_home_read_path(word, context.home_dir)?;
        return Some(PathBuf::from(expanded));
    }
    let spelled = Path::new(word);
    Some(if spelled.is_absolute() {
        spelled.to_path_buf()
    } else {
        directory.join(spelled)
    })
}

/// Whether every separator lets the later step run only when the `cd` and
/// the steps before it succeeded.
fn success_only_chain(model: &CanonicalCommandV1, reported: usize) -> bool {
    let end = model.segments.len().saturating_sub(reported);
    model.segments[..end].windows(2).all(|pair| {
        let Some(length) = pair[1].span.start.checked_sub(pair[0].span.end) else {
            return false;
        };
        let separator: String = model
            .normalized_text
            .chars()
            .skip(pair[0].span.end)
            .take(length)
            .collect();
        matches!(separator.trim(), "&&" | "|")
    })
}

/// Whether the home folder and every folder from it down to `directory` are
/// owned by the home folder's owner and not writable by anyone else.
fn owner_only_below_home(directory: &Path, home: &Path) -> bool {
    let Ok(relative) = directory.strip_prefix(home) else {
        return false;
    };
    let mut folder = home.to_path_buf();
    owner_chain::owner_only_directory(&folder, home)
        && relative.components().all(|component| {
            let Component::Normal(name) = component else {
                return false;
            };
            folder.push(name);
            owner_chain::owner_only_directory(&folder, home)
        })
}

/// A step with no setting, moved `PATH` or wrapper in front of its program.
fn plain_step(step: &CommandSegmentV1) -> bool {
    step.environment_names.is_empty() && !step.path_overridden && step.wrapper_chain.is_empty()
}

/// A step whose own proof names every path it opens, whatever folder it runs
/// in: a listing or a printer, or a `grep` that filters its standard input.
fn prints_named_files(step: &CommandSegmentV1) -> bool {
    if !plain_step(step) {
        return false;
    }
    match step.executable.as_deref() {
        Some(
            "cat" | "head" | "tail" | "wc" | "ls" | "stat" | "sort" | "uniq" | "cut" | "echo"
            | "pwd",
        ) => true,
        // The reader proof accepts leading `-n`, `-E` and `-r` flags alone,
        // joined, or split, as in `-E -n`. The program and the path are still
        // proved after this step.
        Some("sed") => {
            let mut quiet = false;
            let mut saw_flag = false;
            for flag in &step.arguments {
                let Some(letters) = flag.strip_prefix('-').filter(|letters| {
                    !letters.is_empty()
                        && letters
                            .bytes()
                            .all(|byte| matches!(byte, b'n' | b'E' | b'r'))
                }) else {
                    break;
                };
                saw_flag = true;
                quiet |= letters.contains('n');
            }
            saw_flag && quiet
        }
        // The stdin proof stops at `--`, so a dash word after it is the
        // pattern and a later word is a file. It also accepts `-e`.
        Some("grep") => {
            step.pipeline_index > 0
                && crate::pretool::search::safe_grep_stdin_arguments(
                    &step.arguments,
                    &crate::pretool::listing_reads::literal_words(&step.text),
                )
        }
        _ => false,
    }
}

/// The canonical directory of a `cd` operand naming an agent notes directory
/// or a visible directory below one, in the verified user home.
pub(crate) fn verified_note_directory_target(
    value: &str,
    context: super::super::PathContext<'_>,
) -> Option<String> {
    let (directory, home) = own_directory(value, context)?;
    if !note_directory(&directory, &home) {
        return None;
    }
    directory.to_str().map(str::to_owned)
}

/// The absolute path a plain `cd` operand spells, its leading home written out.
fn home_operand(value: &str, context: super::super::PathContext<'_>) -> Option<String> {
    context.cwd?;
    let home = context.home_dir?;
    let spelled;
    let value = match super::home_variable::tilde_spelling(value) {
        Some(spelling) => {
            if !super::home_variable::home_expands_to_one_word(context.home_dir) {
                return None;
            }
            spelled = spelling;
            spelled.as_str()
        }
        None => value,
    };
    if !super::safe_directory_target(value) {
        return None;
    }
    // An unquoted leading `~` expands from the shell's HOME, so it is proved
    // only when that HOME is the declared one.
    let operand = if value.starts_with("~/") {
        if !context.shell_home_matches {
            return None;
        }
        super::super::read_paths::expand_home_read_path(value, Some(home))?
    } else {
        value.to_owned()
    };
    Path::new(&operand).is_absolute().then_some(operand)
}

/// The directory an operand names and the user home, both canonical.
fn own_directory(
    value: &str,
    context: super::super::PathContext<'_>,
) -> Option<(PathBuf, PathBuf)> {
    let home = context.home_dir?;
    let operand = home_operand(value, context)?;
    let supplied = Path::new(&operand);
    // No link anywhere in the spelling: the operand must already be the
    // canonical directory it names.
    if !super::sibling::own_canonical_spelling(supplied) || !supplied.is_dir() {
        return None;
    }
    // `canonicalize` answers with the `\\?\` verbatim form on Windows, which
    // no reported directory is written as, so there the home and the
    // directory are compared in the drive spelling both were checked in.
    #[cfg(windows)]
    let (directory, home) = {
        if !super::sibling::own_canonical_spelling(Path::new(home)) {
            return None;
        }
        (supplied.to_path_buf(), PathBuf::from(home))
    };
    #[cfg(not(windows))]
    let (directory, home) = (supplied.to_path_buf(), std::fs::canonicalize(home).ok()?);
    Some((directory, home))
}

/// `dir` is a notes root or a visible directory below one. A notes root is
/// one of the shared agent note roots or `~/.claude/projects/<project>/memory`,
/// and must resolve to itself.
fn note_directory(dir: &Path, home: &Path) -> bool {
    let rooted = |root: PathBuf, relative: &Path| {
        super::sibling::own_canonical_spelling(&root) && visible(relative)
    };
    let shared = super::super::read_paths::AGENT_NOTE_ROOTS
        .iter()
        .any(|name| {
            let root = name
                .split('/')
                .fold(home.to_path_buf(), |path, part| path.join(part));
            dir.strip_prefix(&root)
                .is_ok_and(|relative| rooted(root.clone(), relative))
        });
    shared || project_memory(dir, home, rooted)
}

fn project_memory(dir: &Path, home: &Path, rooted: impl Fn(PathBuf, &Path) -> bool) -> bool {
    let projects = home.join(".claude").join("projects");
    let Ok(relative) = dir.strip_prefix(&projects) else {
        return false;
    };
    let mut parts = relative.components();
    let (Some(Component::Normal(project)), Some(Component::Normal(memory))) =
        (parts.next(), parts.next())
    else {
        return false;
    };
    !project.to_string_lossy().starts_with('.')
        && memory == "memory"
        && rooted(projects.join(project).join(memory), parts.as_path())
}

fn visible(relative: &Path) -> bool {
    relative.components().all(|component| {
        matches!(component, Component::Normal(part) if !part.to_string_lossy().starts_with('.'))
    })
}
