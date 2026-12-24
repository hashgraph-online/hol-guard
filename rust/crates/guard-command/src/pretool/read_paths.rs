#[path = "read_path_allowances.rs"]
pub(in crate::pretool) mod allowances;
pub(super) use allowances::{
    agent_skill_document, agent_skill_listing_directory, agent_skill_script,
    agent_state_tree_holds_only_documents, inside_agent_state_tree,
    project_skill_listing_directory, skill_link_resolves_over_home, AGENT_NOTE_ROOTS,
};
#[path = "read_feature_directories.rs"]
pub(super) mod feature_directories;
#[path = "read_path_harness_notes.rs"]
pub(super) mod harness_notes;
#[path = "read_path_missing.rs"]
mod missing;
use missing::missing_absolute_read_allowed;
#[path = "hidden_listing.rs"]
pub(super) mod hidden_listing;
#[path = "omp_json_query.rs"]
mod omp_json_query;
#[path = "omp_read_targets.rs"]
pub(super) mod omp_targets;
pub(super) use hidden_listing::{
    absent_probe_hidden_ancestor, home_hidden_content_read, home_hidden_directory,
    home_hidden_size_summary, home_hidden_tool_directory, home_hidden_walk_clears_stores,
    repository_hidden_directory,
};
use hidden_listing::{resolved_home_hidden_content_read, resolved_home_hidden_listing};
#[path = "private_temporary_workspace.rs"]
mod private_temporary;
pub(super) use private_temporary::inside_private_temporary_directory;
#[path = "workspace_scratch_reads.rs"]
mod scratch;
use allowances::{
    agent_home_state, codex_notes_document, execution_output_log, git_config_document,
    git_ref_document, guard_safety_doc, project_skill_document, worktree_gitfile,
};
pub(super) use omp_targets::{
    bounded_omp_directory_read_target, bounded_omp_file_read_target,
    bounded_omp_file_selector_target, bounded_omp_selector_requires_review, missing_read_target,
};

pub(super) fn safe_read_target(argument: &str) -> bool {
    let Some(normalized) = lexical_read_path(argument) else {
        return false;
    };
    let lowered = normalized.to_ascii_lowercase();
    const ROOTS: [&str; 7] = [
        "/etc",
        "/dev",
        "/proc",
        "/sys",
        "/var",
        "/private/etc",
        "/private/var",
    ];
    if lowered.starts_with('/')
        || ROOTS
            .iter()
            .any(|prefix| lowered == *prefix || lowered.starts_with(&format!("{prefix}/")))
        || lowered.starts_with('~')
        || super::sensitive_command(argument)
        || super::sensitive_command(&normalized)
        || super::sensitive_read_path_argument(&normalized)
    {
        return false;
    }
    true
}

/// The lexical floor a path-spelled word shares with every read screen: a
/// bounded length, no shell metacharacter or glob, and no parent component.
///
/// A caller that proves its own target, rather than asking whether the path
/// may be read, still owes the shell's own reading of the word. `..` stays
/// refused here even though the read screens admit a parent component that
/// canonicalizing resolves, because nothing downstream re-reads the spelling.
pub(super) fn bounded_path_spelling(value: &str) -> bool {
    value == value.trim()
        && !value.is_empty()
        && value.len() <= 4096
        && !value.contains([
            '$', '`', '|', ';', '&', '<', '>', '\n', '\r', '\0', '*', '?', '{', '}', '[', ']',
        ])
        && !value.split(['/', '\\']).any(|part| part == "..")
}

/// Share canonical path-risk checks between structured reads and shell reads.
/// Absolute/home-relative targets must resolve; sensitive symlink destinations
/// stay guarded. Unresolved relative targets retain the legacy lexical floor.
pub(super) fn bounded_file_read_target(
    value: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    // A missing harness note is a shell-read exception. Structured tools come
    // through this helper, and a missing note there stays unproved.
    bounded_read_target_with_brackets(value, home_dir, cwd, ReadScreen::default())
}

pub(super) fn existing_regular_read_target(
    value: &str,
    home: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    if value.trim() != value || !bounded_file_read_target(value, home, cwd) {
        return false;
    }
    let expanded = expand_home_read_path(value, home).unwrap_or_else(|| value.to_owned());
    let path = std::path::Path::new(&expanded);
    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(cwd) = cwd {
        std::path::Path::new(&expand_home_read_path(cwd, home).unwrap_or_else(|| cwd.to_owned()))
            .join(path)
    } else {
        return false;
    };
    std::fs::canonicalize(candidate).is_ok_and(|path| path.is_file())
}

pub(super) fn bounded_read_target(
    value: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    allow_directory: bool,
) -> bool {
    bounded_read_target_with_brackets(
        value,
        home_dir,
        cwd,
        ReadScreen {
            allow_directory,
            missing_notes: true,
            ..ReadScreen::default()
        },
    )
}

/// A shell read of an absolute path with nothing at it, for a command no
/// step of which creates a filesystem entry.
///
/// The open fails with `ENOENT`, so the read returns nobody's bytes, and the
/// workspace-relative spelling of the same unresolvable path already passes
/// its own lexical floor. The caller proves that no peer step can plant a
/// file or a link where the kernel would walk, so what is missing now is
/// still missing when the read runs; `bounded_read_target` carries no such
/// proof and keeps the review.
pub(super) fn bounded_missing_absolute_read_target(
    value: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    value == value.trim()
        && bounded_read_target_with_brackets(
            value,
            home_dir,
            cwd,
            ReadScreen {
                missing_absolute: true,
                ..ReadScreen::default()
            },
        )
}

/// A structured read tool opens its path literally, so `[slug]` in a Next.js
/// route is a directory name, not a glob. Brackets are accepted only when the
/// exact spelling resolves to an existing regular file; every other glob
/// metacharacter, and any unresolved bracketed path, stays rejected.
pub(super) fn bounded_structured_file_read_target(
    value: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    bounded_read_target_with_brackets(
        value,
        home_dir,
        cwd,
        ReadScreen {
            literal_brackets: true,
            directory_listing: true,
            request_profile: true,
            ..ReadScreen::default()
        },
    )
}

/// A shell word whose bracket class matches nothing reaches the program
/// exactly as it was typed, so `app/blog/[slug]/page.tsx` names that Next.js
/// route rather than a pattern. The caller proves the class cannot match
/// before asking for this screen; every other glob metacharacter, and any
/// bracketed path that does not resolve, stays rejected.
pub(super) fn bounded_literal_bracket_target(
    value: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    allow_directory: bool,
) -> bool {
    // The screen below resolves the trimmed word, while the shell hands the
    // program the word as it was typed: `app/blog/[slug]/page.tsx ` and
    // `app/blog/[slug]/page.tsx` are two different names, and the first may
    // be a link somewhere this crate would not read. A word that is not
    // already its own trimmed form keeps its review rather than borrowing
    // a neighbour's proof.
    value == value.trim()
        && bounded_read_target_with_brackets(
            value,
            home_dir,
            cwd,
            ReadScreen {
                allow_directory,
                literal_brackets: true,
                missing_notes: true,
                ..ReadScreen::default()
            },
        )
}

/// What a read screen admits besides a resolved regular file. Every flag is
/// a proof the caller already holds, so the default screen admits nothing.
#[derive(Clone, Copy, Default)]
struct ReadScreen {
    allow_directory: bool,
    /// The call names one path and does nothing else with it, so a committed
    /// dotenv template is the ordinary file it is. A shell operand keeps the
    /// whole dotenv family, because what the command does with the path is
    /// the action being judged.
    request_profile: bool,
    literal_brackets: bool,
    missing_notes: bool,
    directory_listing: bool,
    missing_absolute: bool,
}

fn bounded_read_target_with_brackets(
    value: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    screen: ReadScreen,
) -> bool {
    let path = value.trim();
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    if path.is_empty() || path.len() > 4096 {
        return false;
    }
    let has_brackets = path.contains(['[', ']']);
    if path.contains([
        '$', '`', '|', ';', '&', '<', '>', '\n', '\r', '\0', '*', '?', '{', '}',
    ]) || (has_brackets && !screen.literal_brackets)
    {
        return false;
    }
    // The kernel resolves `..` physically, against the working directory or
    // the root, which is what canonicalizing the spelling yields. Only that
    // proof admits a parent component; every lexical fallback still rejects
    // it. Windows normalizes a rooted `..` lexically first, so there a drive,
    // verbatim or root-relative spelling with `..` stays refused.
    let parent_component = path.split(['/', '\\']).any(|part| part == "..");
    let lexical_root = !cfg!(unix) && rooted(value.trim());
    if parent_component && (has_brackets || path.starts_with('~') || lexical_root) {
        return false;
    }
    if path.starts_with('~') && expand_home_read_path(path, home_dir).is_none() {
        return false;
    }
    let expanded = expand_home_read_path(path, home_dir).unwrap_or_else(|| path.to_owned());
    let expanded_path = std::path::Path::new(&expanded);
    let candidate = if expanded_path.is_absolute() {
        expanded_path.to_path_buf()
    } else if let Some(root) = cwd
        .and_then(|root| expand_home_read_path(root, home_dir).or_else(|| Some(root.to_owned())))
        .filter(|root| std::path::Path::new(root).is_absolute())
    {
        std::path::Path::new(&root).join(expanded_path)
    } else {
        return !parent_component && safe_read_target(path);
    };
    if let Ok(canonical) = std::fs::canonicalize(&candidate) {
        // A hard link is a second name for a credential that the path rules
        // below cannot see, so it is never proven an ordinary read. A search
        // that ran out of budget proves nothing either way.
        if !matches!(
            crate::shell_secret_read_links::linked_secret_name(
                &canonical,
                cwd.map(std::path::Path::new),
                home_dir.map(std::path::Path::new),
            ),
            Ok(None)
        ) {
            return false;
        }
        // A structured read tool handed a directory lists its entries, or
        // says it is a directory; either way it returns no file's bytes, so
        // the question is the listing one. A shell walk keeps its own root
        // rules, so the listing screen answers only for that tool.
        let listing = screen.directory_listing
            && canonical.is_dir()
            && !guard_secure_fs::contains_symlink_component(&candidate)
            && resolved_location_allowed(&canonical, home_dir, cwd, false)
            && resolved_home_hidden_listing(&canonical, home_dir);
        return (canonical.is_file()
            || ((screen.allow_directory || listing) && canonical.is_dir()))
            && (listing
                || resolved_read_target_allowed_profile(
                    &candidate,
                    &canonical,
                    home_dir,
                    cwd,
                    screen.request_profile,
                )
                || package_source::installed_package_source(
                    &candidate, &canonical, home_dir, cwd,
                ));
    }
    if has_brackets || parent_component {
        return false;
    }
    // An unresolvable absolute or `~` target cannot prove a bounded file,
    // except, for a shell read, a harness note that does not exist yet, where
    // the read finds nothing. A structured read of it gets the missing-path
    // answer instead. A workspace-relative spelling keeps the pre-existing
    // lexical floor.
    if expanded_path.is_absolute() {
        return (screen.missing_notes
            && harness_notes::missing_document(expanded_path).is_some_and(|resolved| {
                resolved_location_allowed(&resolved, home_dir, cwd, false)
                    && harness_notes::harness_home_document(&resolved, home_dir)
            }))
            || (screen.missing_absolute
                && missing_absolute_read_allowed(expanded_path, home_dir, cwd));
    }
    safe_read_target(path)
}

/// A drive, verbatim, or root-relative spelling does not resolve against the
/// working directory.
pub(super) fn rooted(value: &str) -> bool {
    std::path::Path::new(value).components().any(|component| {
        matches!(
            component,
            std::path::Component::Prefix(_) | std::path::Component::RootDir
        )
    })
}

pub(super) fn verified_path_context(home_dir: Option<&str>, cwd: Option<&str>) -> bool {
    let (Some(home_dir), Some(cwd)) = (home_dir, cwd) else {
        return false;
    };
    context_root_is_absolute(home_dir, Some(home_dir))
        && context_root_is_absolute(cwd, Some(home_dir))
}

pub(super) fn context_root_is_absolute(root: &str, home_dir: Option<&str>) -> bool {
    if root.is_empty() || root.trim() != root {
        return false;
    }
    let expanded = if std::path::Path::new(root).is_absolute() {
        Some(root.to_owned())
    } else {
        expand_home_read_path(root, home_dir)
    };
    expanded.is_some_and(|root| {
        let path = std::path::Path::new(&root);
        path.is_absolute() && std::fs::canonicalize(path).is_ok_and(|canonical| canonical.is_dir())
    })
}

/// Location outside the workspace is not itself a risk. The resolved regular
/// file must still clear every sensitive-path screen.
pub(super) fn resolved_path_allowed(
    canonical: &std::path::Path,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    resolved_path_allowed_in_scope(canonical, home_dir, cwd, false)
}

pub(super) fn resolved_path_allowed_in_scope(
    canonical: &std::path::Path,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    verified_temporary: bool,
) -> bool {
    resolved_path_allowed_for_operation(canonical, home_dir, cwd, verified_temporary, false)
}

/// Whether the actual repository configuration text meets its credential
/// and continued-line screens.
pub fn repository_git_config_text_free(text: &str) -> bool {
    allowances::git_config_text_free(text)
}

/// Whether `canonical`, a resolved file, is a document the repository the
/// session works in keeps below a hidden directory, such as
/// `.claude-plugin/plugin.json`, read from that checkout or from a linked
/// worktree of it, or one of the Git ref documents `git_ref_document` admits
/// (`HEAD`, a branch or tag ref, a linked worktree's `gitdir` pointer),
/// a project skill document, the repository's credential-free `.git/config`,
/// or a linked worktree's `.git` pointer file. Output review repeats the
/// PreToolUse proof so an admitted document can reach the content scanner.
pub fn proven_repository_hidden_document(
    canonical: &std::path::Path,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    let temporary = private_temporary::inside_private_temporary_directory(canonical, home_dir);
    location_allowed(canonical, home_dir, cwd, temporary, true, false)
        && (hidden_listing::repository_hidden_source_document(canonical, home_dir, cwd)
            || project_skill_document(canonical, home_dir, cwd)
            || hidden_listing::repository_hidden_marker_file(canonical, home_dir, cwd)
            || git_ref_document(canonical, home_dir, cwd)
            || git_config_document(canonical, cwd)
            || worktree_gitfile(canonical))
}

pub(super) fn resolved_path_allowed_for_operation(
    canonical: &std::path::Path,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    verified_temporary: bool,
    read_only: bool,
) -> bool {
    path_allowed_for_operation(
        canonical,
        home_dir,
        cwd,
        verified_temporary,
        read_only,
        false,
    )
}

fn path_allowed_for_operation(
    canonical: &std::path::Path,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    verified_temporary: bool,
    read_only: bool,
    request_profile: bool,
) -> bool {
    path_gate(
        canonical,
        home_dir,
        cwd,
        verified_temporary,
        read_only,
        true,
        request_profile,
        true,
    )
        // A directory named for a login feature inside a repository is code,
        // not a credential store; every other screen still runs on the path.
        || (read_only
            && feature_directories::feature_only_credential_name(canonical, home_dir)
            && path_gate(
                canonical,
                home_dir,
                cwd,
                verified_temporary,
                read_only,
                false,
                request_profile,
                true,
            ))
}

#[allow(clippy::too_many_arguments)]
fn path_gate(
    canonical: &std::path::Path,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    verified_temporary: bool,
    read_only: bool,
    credential_names: bool,
    request_profile: bool,
    saved_output: bool,
) -> bool {
    // Reading a scratch file in the private temporary directory is routine.
    let temporary = verified_temporary
        || (read_only
            && private_temporary::inside_private_temporary_directory(canonical, home_dir));
    if !location_allowed(
        canonical,
        home_dir,
        cwd,
        temporary,
        credential_names,
        request_profile,
    ) || !((if request_profile
        && super::search_scope_tracked::names::tracked_dotenv_template(canonical, cwd)
    {
        guard_secure_fs::hidden_request_parts_allowed(canonical)
    } else {
        guard_secure_fs::hidden_read_parts_allowed(canonical)
    }) || (read_only && guard_secure_fs::hidden_empty_work_tree_file(canonical))
        || (read_only && project_dotfile_read(canonical, home_dir))
        || guard_safety_doc(canonical, home_dir)
        || (read_only
            && (agent_skill_document(canonical, home_dir)
                || agent_skill_script(canonical, home_dir)
                || agent_home_state(canonical, home_dir)
                || project_skill_document(canonical, home_dir, cwd)
                || codex_notes_document(canonical, home_dir)
                || harness_notes::harness_home_document(canonical, home_dir)
                || git_ref_document(canonical, home_dir, cwd)
                || git_config_document(canonical, cwd)
                || worktree_gitfile(canonical)
                || scratch::workspace_scratch_read(canonical, home_dir, cwd)
                || scratch::private_temporary_scratch_read(canonical, home_dir)
                || virtualenv_activation_script(canonical)
                || hidden_listing::repository_hidden_source_document(canonical, home_dir, cwd)
                || hidden_listing::repository_hidden_marker_file(canonical, home_dir, cwd)
                || (saved_output
                    && (super::cursor_session_outputs::own_output(canonical, home_dir)
                        || super::claude_session_outputs::own_output(canonical, home_dir)))))
        || (read_only && execution_output_log(canonical, home_dir)))
    {
        return false;
    }
    true
}

/// The gate above, plus the hidden-home content screen, for a read whose
/// spelling the caller still holds.
///
/// The screen is asked here rather than inside the gate itself for two
/// reasons. The gate answers listings and write screens too, and a listing
/// asks a different question: `ls -la ~/.local/share/data` prints entry names
/// and has its own screen, which this rule must not stand in for. And a
/// spelling that reached the path through a link keeps its review, because a
/// link below an install root or a skill root is exactly how a benign name
/// reaches a tree whose own rule would refuse it.
pub(super) fn resolved_read_target_allowed(
    candidate: &std::path::Path,
    canonical: &std::path::Path,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    resolved_read_target_allowed_profile(candidate, canonical, home_dir, cwd, false)
}

/// The read-target gate above, for a call that names one path and does
/// nothing else with it.
fn resolved_read_target_allowed_profile(
    candidate: &std::path::Path,
    canonical: &std::path::Path,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    request_profile: bool,
) -> bool {
    let linked = guard_secure_fs::contains_symlink_component(candidate);
    // A link to a saved log is not that log. The same canonical file is still
    // allowed when another rule admits it without the saved-output exception.
    (path_allowed_for_operation(canonical, home_dir, cwd, false, true, request_profile)
        && (!linked
            || path_gate(
                canonical,
                home_dir,
                cwd,
                false,
                true,
                true,
                request_profile,
                false,
            )))
        || (!linked
            && resolved_location_allowed(canonical, home_dir, cwd, false)
            && resolved_home_hidden_content_read(canonical, home_dir))
}

/// A Python virtual environment's activation script, proven by the
/// environment's own marker file rather than by the directory's name.
///
/// `source .venv/bin/activate` is the first thing work in a Python project
/// does, and the floor that decides what such a command may run has to read
/// the script to learn it. `.venv` is a hidden component, so the hidden-path
/// screen refused the read and the command kept no owners at all. PEP 405
/// puts `pyvenv.cfg` directly above `bin/`, and only `venv`, `virtualenv` and
/// `uv` write it, so that marker is what admits the read: a hidden directory
/// called `.venv` with no marker beside it stays refused, and a marked
/// environment under any other name reads. The path is already canonical, so
/// no link can dress another file as an activation script.
pub(super) fn virtualenv_activation_script(canonical: &std::path::Path) -> bool {
    const ACTIVATION_SCRIPTS: [&str; 5] = [
        "activate",
        "activate.csh",
        "activate.fish",
        "activate.nu",
        "activate.ps1",
    ];
    let lowered = |path: &std::path::Path| {
        path.file_name()
            .map(|name| name.to_string_lossy().to_ascii_lowercase())
    };
    if !lowered(canonical).is_some_and(|name| ACTIVATION_SCRIPTS.contains(&name.as_str())) {
        return false;
    }
    let Some(binaries) = canonical.parent() else {
        return false;
    };
    // POSIX environments keep their programs in `bin`, Windows ones in
    // `Scripts`; the marker sits directly above either.
    if !lowered(binaries).is_some_and(|name| name == "bin" || name == "scripts") {
        return false;
    }
    binaries
        .parent()
        .is_some_and(|root| root.join("pyvenv.cfg").is_file())
}

/// A project's own dotfile in a checkout, read as the document it is.
///
/// The home directory is handed over so a dotfiles repository cannot make the
/// home directory itself the work tree that admits `~/.claude.json`.
fn project_dotfile_read(canonical: &std::path::Path, home_dir: Option<&str>) -> bool {
    let home = home_dir.and_then(|home| std::fs::canonicalize(home).ok());
    guard_secure_fs::hidden_project_document(canonical, home.as_deref())
}

/// Every resolved-path screen except the hidden-component one: system roots,
/// another user's home, sensitive families and credential-named paths.
pub(super) fn resolved_location_allowed(
    canonical: &std::path::Path,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    verified_temporary: bool,
) -> bool {
    location_allowed(canonical, home_dir, cwd, verified_temporary, true, false)
}

fn location_allowed(
    canonical: &std::path::Path,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    verified_temporary: bool,
    credential_names: bool,
    request_profile: bool,
) -> bool {
    let rendered = canonical.to_string_lossy().replace('\\', "/");
    let lowered = rendered.to_ascii_lowercase();
    const ROOTS: [&str; 7] = [
        "/etc",
        "/dev",
        "/proc",
        "/sys",
        "/var",
        "/private/etc",
        "/private/var",
    ];
    !((!verified_temporary
        && !private_temporary::inside_private_temporary_workspace(canonical, home_dir, cwd)
        && ROOTS
            .iter()
            .any(|prefix| lowered == *prefix || lowered.starts_with(&format!("{prefix}/"))))
        || foreign_user_home(canonical, home_dir, cwd)
        // A committed dotenv template is read past the dotenv family screen
        // only where the index and the secret scan prove it is the template
        // its name claims. A key-named document is read past the key family
        // only where the name screen below runs, which still matches it and
        // clears it only through the committed-document proof. Every other
        // family, and every path a command acts on rather than names, answers
        // unchanged.
        || ((if credential_names {
            guard_secure_fs::sensitive_path_family_beside_name_proof(canonical)
        } else {
            guard_secure_fs::sensitive_path_family(canonical)
        })
        .is_some()
            && !(request_profile
                && super::search_scope_tracked::names::tracked_dotenv_template(canonical, cwd)))
        || (credential_names
            && if request_profile {
                super::search_scope_tracked::names::unproven_request(canonical, cwd)
            } else {
                super::search_scope_tracked::names::unproven(canonical, cwd)
            }))
}

pub(super) fn foreign_user_home(
    canonical: &std::path::Path,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    let user_root = ["/home", "/Users"].iter().find_map(|root| {
        let relative = canonical.strip_prefix(root).ok()?;
        let user = relative.components().next()?;
        Some(std::path::Path::new(root).join(user.as_os_str()))
    });
    user_root.is_some_and(|user_root| {
        ![home_dir, cwd]
            .into_iter()
            .flatten()
            .any(|root| std::fs::canonicalize(root).is_ok_and(|root| root.starts_with(&user_root)))
    })
}

pub(super) fn expand_home_read_path(path: &str, home_dir: Option<&str>) -> Option<String> {
    let rest = path.strip_prefix('~')?;
    if !rest.is_empty() && !rest.starts_with('/') {
        return None;
    }
    let home = home_dir?.trim();
    if home.is_empty() || !std::path::Path::new(home).is_absolute() {
        return None;
    }
    if rest.is_empty() {
        return Some(home.to_owned());
    }
    #[cfg(windows)]
    let rest = rest.trim_start_matches('/').replace('/', "\\");
    #[cfg(not(windows))]
    let rest = rest.trim_start_matches('/');
    Some(
        std::path::Path::new(home)
            .join(rest)
            .to_string_lossy()
            .into_owned(),
    )
}

pub(super) fn lexical_read_path(value: &str) -> Option<String> {
    if value.is_empty() || value.contains(['\0', '\n', '\r', '%', '*', '?', '[', ']', '{', '}']) {
        return None;
    }
    let unified = value.replace('\\', "/");
    let absolute = unified.starts_with('/');
    let mut parts = Vec::new();
    for part in unified.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." || part.starts_with('~') {
            return None;
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return None;
    }
    let mut normalized = String::new();
    if absolute {
        normalized.push('/');
    }
    normalized.push_str(&parts.join("/"));
    Some(normalized)
}

#[path = "package_source_reads.rs"]
mod package_source;

#[cfg(test)]
#[path = "read_output_tests.rs"]
mod execution_output_tests;

#[cfg(test)]
#[path = "hidden_listing_published_tests.rs"]
mod hidden_listing_published_tests;
#[cfg(test)]
#[path = "hidden_listing_tests.rs"]
mod hidden_listing_tests;

#[cfg(test)]
#[path = "directory_read_tests.rs"]
mod directory_read_tests;

#[cfg(all(test, unix))]
#[path = "directory_read_tmp_alias_tests.rs"]
mod directory_read_tmp_alias_tests;

#[cfg(test)]
#[path = "read_request_template_tests.rs"]
mod read_request_template_tests;
