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

/// The canonical directory of a leading `cd` into an agent notes directory,
/// or into a tool's own folder in the user home when every later step only
/// lists or prints.
///
/// `cd ~/.agents/skills/release-notes && cat SKILL.md` reads what `cat
/// ~/.agents/skills/release-notes/SKILL.md` reads, and each of those readers
/// is proved on the path it opens. A search, a Git read or a program is
/// judged by the folder it runs in, so it keeps the review the direct form
/// has.
pub(crate) fn verified_home_directory_target(
    model: &CanonicalCommandV1,
    value: &str,
    context: super::super::PathContext<'_>,
) -> Option<String> {
    verified_note_directory_target(value, context).or_else(|| {
        let steps = model.segments.get(1..)?;
        if steps.is_empty()
            || !steps.iter().all(prints_named_files)
            || steps.iter().any(names_hidden_entry)
        {
            return None;
        }
        // A `;` or `||` can run the later read in the original directory
        // when the `cd` fails. This fallback proves the read only in the
        // entered folder, so it covers a chain that runs there or not at all.
        if !success_only_chain(model) {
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
        // A visible name can still open a hidden entry, as `public/notes.md`
        // does when `public` links to `.private`. The later read is then
        // judged from inside the entered folder, where that hidden document
        // can pass a screen its full path from the session does not.
        if steps
            .iter()
            .any(|step| resolves_outside_visible_names(&directory, step, context))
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
fn names_hidden_entry(step: &CommandSegmentV1) -> bool {
    file_operands(step).any(|word| {
        word.split('/')
            .any(|part| part.starts_with('.') && part != "." && part != "..")
    })
}

/// Whether a later file operand resolves to a hidden entry the spelling did
/// not name, or to a path outside the entered folder. A missing name is left
/// to the read proof: there is no file yet for a link to redirect.
fn resolves_outside_visible_names(
    directory: &Path,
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
        let Ok(canonical) = std::fs::canonicalize(&joined) else {
            // A missing leaf still opens through every directory that exists
            // now. Someone who can write one of those directories can put a
            // link there before the shell reads it.
            return home
                .as_ref()
                .is_none_or(|home| unresolved_operand_leaves_owner_chain(&base, &joined, home));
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
            .is_none_or(|home| spelled_route_leaves_owner_chain(&base, &joined, home))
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

/// The words a later step opens as files. A `grep` that filters standard
/// input opens none, and neither does `echo` or `pwd`. `sed` opens the words
/// after its script. After `--`, a dash-prefixed word is a file.
fn file_operands(step: &CommandSegmentV1) -> impl Iterator<Item = &str> {
    let executable = step.executable.as_deref();
    let opens_files = matches!(
        executable,
        Some("cat" | "head" | "tail" | "wc" | "ls" | "stat" | "sort" | "uniq" | "cut" | "sed")
    );
    let mut operands = Vec::new();
    if opens_files {
        let mut rest_are_files = false;
        let mut skip_sed_script = executable == Some("sed");
        let mut sed_expression = false;
        let mut skip_option_value = false;
        for word in &step.arguments {
            if executable == Some("sed") && !rest_are_files && word == "-e" {
                sed_expression = true;
                skip_sed_script = false;
                continue;
            }
            if sed_expression {
                sed_expression = false;
                continue;
            }
            if skip_option_value {
                skip_option_value = false;
                continue;
            }
            if !rest_are_files && word == "--" {
                rest_are_files = true;
                continue;
            }
            if !rest_are_files && word.starts_with('-') {
                skip_option_value =
                    executable.is_some_and(|name| option_takes_separate_value(name, word));
                continue;
            }
            if skip_sed_script {
                skip_sed_script = false;
                continue;
            }
            operands.push(word.as_str());
        }
    }
    operands.into_iter()
}

/// Whether `flag` is a separate option whose next word is its value, not a
/// file. Attached values such as `-d:` and `-f1` stay on the flag itself.
fn option_takes_separate_value(executable: &str, flag: &str) -> bool {
    match executable {
        "head" | "tail" => matches!(flag, "-n" | "-c" | "--lines" | "--bytes"),
        "cut" => matches!(
            flag,
            "-d" | "-f" | "-b" | "-c" | "--delimiter" | "--fields" | "--bytes" | "--characters"
        ),
        "sort" => matches!(flag, "-k" | "-t" | "--key" | "--field-separator"),
        "uniq" => matches!(flag, "-f" | "-s" | "-w"),
        "stat" => matches!(flag, "-c" | "--format" | "--printf"),
        _ => false,
    }
}

/// Whether a name that does not resolve yet still passes through a hidden
/// entry, a link, or a directory someone else can change.
fn unresolved_operand_leaves_owner_chain(base: &Path, joined: &Path, home: &Path) -> bool {
    let Ok(relative) = joined.strip_prefix(base) else {
        return true;
    };
    if relative.components().any(|component| {
        !matches!(component, Component::Normal(name) if !name.to_string_lossy().starts_with('.'))
    }) {
        return true;
    }
    let mut current = base.to_path_buf();
    let mut deepest = base.to_path_buf();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return true;
        };
        current.push(name);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => return true,
            Ok(_) => deepest = current.clone(),
            Err(_) => break,
        }
    }
    !descendant_directories_owner_only(base, &deepest, home)
}

/// Whether the spelling of an operand, including each link it follows, passes
/// through a folder someone other than the home owner can change, or leaves
/// the entered folder.
fn spelled_route_leaves_owner_chain(base: &Path, joined: &Path, home: &Path) -> bool {
    let mut pending = vec![joined.to_path_buf()];
    let mut hops = 0;
    while let Some(path) = pending.pop() {
        hops += 1;
        if hops > 16 {
            return true;
        }
        let Ok(relative) = path.strip_prefix(base) else {
            return true;
        };
        let mut current = base.to_path_buf();
        if !owner_only_directory(&current, home) {
            return true;
        }
        let mut components = relative.components();
        while let Some(component) = components.next() {
            let Component::Normal(name) = component else {
                return true;
            };
            current.push(name);
            let Ok(metadata) = std::fs::symlink_metadata(&current) else {
                break;
            };
            if metadata.file_type().is_symlink() {
                let Ok(target) = std::fs::read_link(&current) else {
                    return true;
                };
                let mut next = if target.is_absolute() {
                    target
                } else {
                    current.parent().unwrap_or(base).join(target)
                };
                for rest in components {
                    let Component::Normal(name) = rest else {
                        return true;
                    };
                    next.push(name);
                }
                pending.push(next);
                break;
            }
            if metadata.is_dir() && !owner_only_directory(&current, home) {
                return true;
            }
        }
    }
    false
}

/// Whether `folder` is a directory only the home folder's owner may change.
#[cfg(unix)]
fn owner_only_directory(folder: &Path, home: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(owner) = std::fs::metadata(home).ok().map(|home| home.uid()) else {
        return false;
    };
    std::fs::metadata(folder).is_ok_and(|metadata| {
        metadata.is_dir() && metadata.uid() == owner && metadata.mode() & 0o022 == 0
    }) && std::fs::symlink_metadata(folder).is_ok_and(|entry| entry.uid() == owner)
}

/// Windows does not admit this fallback.
#[cfg(not(unix))]
fn owner_only_directory(_folder: &Path, _home: &Path) -> bool {
    false
}

/// Whether every directory from the entered folder down to `canonical` is
/// one only the home folder's owner may change.
#[cfg(unix)]
fn descendant_directories_owner_only(base: &Path, canonical: &Path, home: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(owner) = std::fs::metadata(home).ok().map(|home| home.uid()) else {
        return false;
    };
    let Ok(relative) = canonical.strip_prefix(base) else {
        return false;
    };
    let mut folder = base.to_path_buf();
    relative.components().all(|component| {
        let Component::Normal(name) = component else {
            return false;
        };
        folder.push(name);
        if !folder.is_dir() {
            return true;
        }
        std::fs::metadata(&folder)
            .is_ok_and(|metadata| metadata.uid() == owner && metadata.mode() & 0o022 == 0)
            && std::fs::symlink_metadata(&folder).is_ok_and(|entry| entry.uid() == owner)
    })
}

/// Windows does not admit this fallback, so no descendant chain is proved.
#[cfg(not(unix))]
fn descendant_directories_owner_only(_base: &Path, _canonical: &Path, _home: &Path) -> bool {
    false
}

/// Whether every separator lets the later step run only when the `cd` and
/// the steps before it succeeded.
fn success_only_chain(model: &CanonicalCommandV1) -> bool {
    model.segments.windows(2).all(|pair| {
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
#[cfg(unix)]
fn owner_only_below_home(directory: &Path, home: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(owner) = std::fs::metadata(home).ok().map(|home| home.uid()) else {
        return false;
    };
    let owned = |folder: &Path| {
        std::fs::metadata(folder).is_ok_and(|metadata| {
            metadata.is_dir() && metadata.uid() == owner && metadata.mode() & 0o022 == 0
        }) && std::fs::symlink_metadata(folder).is_ok_and(|entry| entry.uid() == owner)
    };
    let Ok(relative) = directory.strip_prefix(home) else {
        return false;
    };
    let mut folder = home.to_path_buf();
    owned(&folder)
        && relative.components().all(|component| {
            let Component::Normal(name) = component else {
                return false;
            };
            folder.push(name);
            owned(&folder)
        })
}

/// Windows has no owner-and-mode check for the folders below home, so this
/// fallback does not admit an ordinary tool folder there and the `cd` keeps
/// its review.
#[cfg(not(unix))]
fn owner_only_below_home(_directory: &Path, _home: &Path) -> bool {
    false
}

/// A step whose own proof names every path it opens, whatever folder it runs
/// in: a listing or a printer, or a `grep` that filters its standard input.
fn prints_named_files(step: &CommandSegmentV1) -> bool {
    if !step.environment_names.is_empty() || step.path_overridden || !step.wrapper_chain.is_empty()
    {
        return false;
    }
    match step.executable.as_deref() {
        Some(
            "cat" | "head" | "tail" | "wc" | "ls" | "stat" | "sort" | "uniq" | "cut" | "echo"
            | "pwd",
        ) => true,
        // The reader proof accepts `-n`, `-E` and `-r` alone or joined, as in
        // `-nE`. The program and the path are still proved after this step.
        Some("sed") => step.arguments.first().is_some_and(|flag| {
            flag.strip_prefix('-').is_some_and(|letters| {
                !letters.is_empty()
                    && letters
                        .bytes()
                        .all(|byte| matches!(byte, b'n' | b'E' | b'r'))
                    && letters.contains('n')
            })
        }),
        Some("grep") => {
            let plain =
                |flag: &String| flag.len() > 1 && flag[1..].chars().all(|c| "ivEcnFox".contains(c));
            step.pipeline_index > 0
                && matches!(step.arguments.as_slice(), [flags @ .., pattern]
                    if !pattern.starts_with('-')
                        && flags.iter().all(|flag| flag.starts_with('-') && plain(flag)))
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
