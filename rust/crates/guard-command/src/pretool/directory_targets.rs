//! Directory targets for `cd` and `git -C`.
//!
//! Windows agents run POSIX commands through a shell that drops an unquoted
//! backslash, while the Windows parser keeps it. A drive path is therefore
//! proved only when every backslash in its segment survives the shell, and
//! only in the exact spelling of its canonical path.

#[path = "directory_targets_git_bash.rs"]
pub(crate) mod git_bash;
#[path = "directory_targets_home_variable.rs"]
pub(crate) mod home_variable;
#[path = "directory_targets_logical_climb.rs"]
pub(crate) mod logical_climb;
#[path = "directory_targets_notes.rs"]
pub(crate) mod notes;
#[path = "directory_targets_quoted_brackets.rs"]
pub(crate) mod quoted_brackets;
#[path = "directory_targets_sibling.rs"]
pub(crate) mod sibling;
#[path = "directory_targets_tmp_alias.rs"]
pub(crate) mod tmp_alias;

#[cfg(unix)]
#[path = "path_trust.rs"]
pub(in crate::pretool) mod path_trust;

pub(crate) fn safe_directory_target(target: &str) -> bool {
    safe_directory_target_with(target, false)
}

/// [`safe_directory_target`], except that `[` and `]` pass when
/// `literal_brackets` says the command quotes them (see [`quoted_brackets`]).
fn safe_directory_target_with(target: &str, literal_brackets: bool) -> bool {
    safe_directory_target_shape(target, literal_brackets) && !super::sensitive_command(target)
}

/// Every screen of [`safe_directory_target_with`] except the name screen.
fn safe_directory_target_shape(target: &str, literal_brackets: bool) -> bool {
    // Windows spells an absolute directory with backslash separators. Check
    // a drive-absolute target in its forward-slash form; a backslash anywhere
    // else may be a shell escape and stays rejected.
    #[cfg(windows)]
    if let Some(target) = windows_drive_target(target) {
        return safe_directory_target_shape(&target, literal_brackets);
    }
    let tilde_head = target
        .strip_prefix('~')
        .map(|rest| rest.split('/').next().unwrap_or(""));
    let directory_history = tilde_head.is_some_and(|head| {
        head.starts_with(['+', '-'])
            || (!head.is_empty() && head.bytes().all(|byte| byte.is_ascii_digit()))
    });
    crate::is_plain_cd_target(target)
        && !directory_history
        && !target.contains(['*', '?', '\\'])
        && (literal_brackets || !target.contains(['[', ']']))
        && !super::normalized_haystack(target)
            .split('/')
            .any(|component| matches!(component, ".ssh" | ".aws" | ".kube" | ".gnupg" | ".docker"))
}

pub(super) fn verified_cwd_target(value: &str, context: super::PathContext<'_>) -> Option<String> {
    let value = git_bash::drive_reading(value, context.cwd.map(std::path::Path::new));
    verified_cwd_target_with(&value, context, false)
}

/// [`verified_cwd_target`] for a folder a program is handed as an option. The
/// program reads the spelling itself, so a drive path as Git Bash spells it
/// is not read as one.
pub(super) fn verified_option_target(
    value: &str,
    context: super::PathContext<'_>,
) -> Option<String> {
    verified_cwd_target_with(value, context, false)
}

fn verified_cwd_target_with(
    value: &str,
    context: super::PathContext<'_>,
    literal_brackets: bool,
) -> Option<String> {
    // `$HOME` and `${HOME}` name the directory `~` names, and reach the shell
    // the same way. `home_targets_unquoted` has already turned back a segment
    // that keeps the spelling literal, so the proof below is the tilde's own.
    let spelled;
    let value = match home_variable::tilde_spelling(value) {
        Some(spelling) => {
            // Unlike `~`, the expansion is split on the shell's IFS, so a
            // home path holding whitespace reaches the program as several
            // words the tilde proof would not describe.
            if !home_variable::home_expands_to_one_word(context.home_dir) {
                return None;
            }
            spelled = spelling;
            spelled.as_str()
        }
        None => value,
    };
    // A checkout named for its service (`~/Code/token-service`) trips the
    // name screen on its own folder; that screen is settled once the target
    // resolves, against the path with the folder renamed, on every host.
    let checkout_named = super::sensitive_command(value);
    if context.home_dir.is_none()
        || context.cwd.is_none()
        || !safe_directory_target_shape(value, literal_brackets)
    {
        return None;
    }
    // An unquoted leading `~` expands from the shell's HOME, so it is proved
    // only when that HOME is the declared one.
    let expanded;
    let value = if value == "~" || value.starts_with("~/") {
        if !context.shell_home_matches {
            return None;
        }
        expanded = super::read_paths::expand_home_read_path(value, context.home_dir)?;
        expanded.as_str()
    } else {
        value
    };
    let supplied = std::path::Path::new(value);
    // On Windows a path that starts with a separator and names no drive is one
    // folder to Git Bash and another to Windows, so it proves neither.
    if supplied.has_root() && !supplied.is_absolute() {
        return None;
    }
    // Only a spelling the command anchors itself may name its target through
    // a link; a relative operand follows the shell's logical `$PWD`.
    let anchored = supplied.is_absolute();
    let joined;
    let supplied = if supplied.is_absolute() {
        supplied
    } else {
        joined = relative_cwd_target(value, context)?;
        joined.as_path()
    };
    let canonical = std::fs::canonicalize(supplied).ok()?;
    // The user's private macOS temporary directory is as much theirs as
    // home, and agents put worktrees there, so a directory below it is a
    // target like one below home. Every other location check still applies.
    let temporary =
        super::read_paths::inside_private_temporary_directory(&canonical, context.home_dir);
    // Non-aliased targets avoid CDPATH and logical/physical cwd ambiguity.
    if !absolute_path_spelling_matches(supplied, &canonical, anchored)
        || !canonical.is_dir()
        || !(super::read_paths::resolved_path_allowed_in_scope(
            &canonical,
            context.home_dir,
            context.cwd,
            temporary,
        ) || super::read_paths::feature_directories::checkout_named_directory_allowed(
            &canonical,
            context.home_dir,
            context.cwd,
            temporary,
        ))
    {
        return None;
    }
    if checkout_named
        && !super::read_paths::feature_directories::checkout_name_only(&canonical, context.home_dir)
    {
        return None;
    }
    // Later operand proofs expect the cwd spelling the harness reports.
    #[cfg(windows)]
    let canonical = std::path::PathBuf::from(supplied.to_str()?.replace('/', "\\"));
    canonical.to_str().map(str::to_owned)
}

/// A `cd` operand that climbs out of the cwd, such as `cd ..` or
/// `cd ../app`, proved for read-only steps only (see `sibling::climbed`). It
/// must name its canonical directory exactly and clear the read screens an
/// absolute `cd` does. Write, Git write and contained-run routes keep
/// [`verified_cwd_target`], which proves `..` only into a linked worktree.
pub(crate) fn verified_climb_target(
    value: &str,
    context: super::PathContext<'_>,
) -> Option<String> {
    if context.home_dir.is_none() || !safe_directory_target(value) {
        return None;
    }
    let supplied = sibling::climbed(value, std::path::Path::new(context.cwd?))?;
    // The user's private macOS temporary directory is as much theirs as home,
    // and agents keep checkouts there, so a climb inside it clears the same
    // screens an absolute `cd` to the same directory clears. Without this the
    // two spellings of one directory would not answer alike.
    let temporary =
        super::read_paths::inside_private_temporary_directory(&supplied, context.home_dir);
    // The climb names its directory in the spelling the harness reports, so
    // the read screens below and every later operand proof see that spelling
    // rather than the `\\?\` verbatim form `canonicalize` answers with on
    // Windows, which no reported directory is written as.
    if !sibling::own_canonical_spelling(&supplied)
        || !supplied.is_dir()
        || !super::read_paths::resolved_path_allowed_in_scope(
            &supplied,
            context.home_dir,
            context.cwd,
            temporary,
        )
    {
        return None;
    }
    supplied.to_str().map(str::to_owned)
}

/// POSIX `cd` skips the CDPATH search for operands that begin with `.` or
/// `..`; any other relative operand needs proof that CDPATH is unset. The
/// lexical join is what a logical `cd` reaches, so the caller's spelling
/// check rejects symlinked components. `..` is proved here only into a
/// linked worktree of the session's repository (see `sibling`); read-only
/// steps may also follow a plain climb (see `verified_climb_target`).
/// Elsewhere the
/// shell resolves it against its logical `$PWD`, which may name a symlinked
/// parent the reported cwd does not show. On Windows a `:` can name a
/// drive-relative path (`C:src`) or an alternate data stream, and Git Bash
/// resolves a root-relative `/etc` against its own root rather than the
/// cwd's drive, so neither is joined; the caller's exact-spelling check
/// covers case, short names and junctions there.
fn relative_cwd_target(value: &str, context: super::PathContext<'_>) -> Option<std::path::PathBuf> {
    if value.starts_with('~')
        || (cfg!(windows) && (value.contains(':') || value.starts_with(['/', '\\'])))
    {
        return None;
    }
    let dotted = value == "." || value.starts_with("./") || value.starts_with("../");
    if !dotted && !context.cdpath_unset {
        return None;
    }
    let base = std::path::Path::new(context.cwd?);
    if !base.is_absolute() {
        return None;
    }
    let mut joined = std::path::PathBuf::new();
    for component in base.join(value).components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                return sibling::linked_root(value, base);
            }
            other => joined.push(other),
        }
    }
    Some(joined)
}

fn absolute_path_spelling_matches(
    supplied: &std::path::Path,
    canonical: &std::path::Path,
    anchored: bool,
) -> bool {
    if canonical == supplied {
        return true;
    }
    // macOS exposes the root temporary directory through this fixed system
    // alias. Permit the exact canonical suffix.
    if tmp_alias::private_tmp_spelling(supplied).is_some_and(|spelling| spelling == canonical) {
        return true;
    }
    // Other links count only when nobody but this user or root can retarget
    // them, such as `/var -> private/var` or a link in the user's own
    // directory. A link in a directory others can write stays rejected.
    #[cfg(unix)]
    {
        anchored && path_trust::trusted_link_spelling(supplied, canonical)
    }
    // Windows canonical paths carry the verbatim prefix.
    #[cfg(windows)]
    {
        let _ = anchored;
        supplied
            .to_str()
            .is_some_and(|text| exact_drive_spelling(text, canonical))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (supplied, canonical, anchored);
        false
    }
}

/// The forward-slash form of a backslash-separated drive-absolute path.
pub(crate) fn windows_drive_target(target: &str) -> Option<String> {
    let bytes = target.as_bytes();
    (bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\')
        .then(|| target.replace('\\', "/"))
}

/// Whether a segment's drive-path arguments reach the program as parsed.
pub(crate) fn drive_targets_quoted(segment: &crate::CommandSegmentV1) -> bool {
    !cfg!(windows)
        || !segment
            .arguments
            .iter()
            .any(|argument| windows_drive_target(argument).is_some())
        || !shell_alters_backslash(&segment.text)
}

/// Whether every argument that names home reaches the program after the shell
/// expands it, as the path proofs assume. A quoted or escaped `~`, and an
/// equally quoted or escaped `$HOME`, stay literal relative paths that name a
/// different directory, so a segment that spells one is refused rather than
/// proved against home.
pub(crate) fn home_targets_unquoted(segment: &crate::CommandSegmentV1) -> bool {
    (!segment
        .arguments
        .iter()
        .any(|argument| argument.starts_with('~'))
        || !shell_keeps_tilde_literal(&segment.text))
        && home_variable::home_variables_expand(segment)
}

/// Whether a `~`-spelled executable reaches the shell as the home path the
/// path proofs resolve it to. A quoted or escaped `~` stays a literal
/// relative name, which the shell looks for under the working directory —
/// the one place the agent writes without review.
pub(crate) fn home_executable_unquoted(segment: &crate::CommandSegmentV1) -> bool {
    !segment
        .executable
        .as_deref()
        .is_some_and(|executable| executable.starts_with('~'))
        || !shell_keeps_tilde_literal(&segment.text)
}

/// Search reads also accept a quoted `~` when the working directory has no
/// `~` entry: the literal relative path then names nothing, so the search
/// reads nothing, and the home spelling has already cleared the read screens.
pub(crate) fn search_home_targets_safe(
    segment: &crate::CommandSegmentV1,
    cwd: Option<&str>,
    home_dir: Option<&str>,
) -> bool {
    home_targets_unquoted(segment)
        || cwd
            .map(|cwd| {
                super::read_paths::expand_home_read_path(cwd, home_dir)
                    .unwrap_or_else(|| cwd.to_owned())
            })
            .filter(|cwd| std::path::Path::new(cwd).is_absolute())
            .is_some_and(|cwd| {
                matches!(
                    std::fs::symlink_metadata(std::path::Path::new(&cwd).join("~")),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound
                )
            })
}

fn shell_keeps_tilde_literal(text: &str) -> bool {
    let mut quote = None;
    let mut escaped = false;
    let mut word_start = true;
    let chars: Vec<char> = text.chars().collect();
    for (index, character) in chars.iter().copied().enumerate() {
        if escaped {
            escaped = false;
            if character == '~' {
                return true;
            }
            word_start = false;
            continue;
        }
        // `~"/project"` and `''~/project` keep the tilde literal, yet strip to
        // `~/project`, which must not be proved as that home path.
        if quote.is_none()
            && word_start
            && character == '~'
            && (mixed_tilde_prefix(&chars[index + 1..])
                || index > 0 && matches!(chars[index - 1], '\'' | '"'))
        {
            return true;
        }
        match (quote, character) {
            (Some(_), '~') => return true,
            (None | Some('"'), '\\') => escaped = true,
            (None, '\'' | '"') => quote = Some(character),
            (Some(open), _) if character == open => quote = None,
            (None, character) if is_shell_word_boundary(character) => {
                word_start = true;
                continue;
            }
            _ => {}
        }
        if quote.is_none() && !(word_start && matches!(character, '\'' | '"')) {
            word_start = false;
        }
    }
    false
}

/// A quote or escape between a word-initial `~` and the first unquoted `/`
/// means the shell will not perform the home expansion the path proof assumes.
fn mixed_tilde_prefix(rest: &[char]) -> bool {
    let mut escaped = false;
    for character in rest.iter().copied() {
        if escaped {
            return true;
        }
        match character {
            '\\' => escaped = true,
            '\'' | '"' => return true,
            '/' => return false,
            character if is_shell_word_boundary(character) => return false,
            _ => {}
        }
    }
    false
}

fn is_shell_word_boundary(character: char) -> bool {
    character.is_whitespace() || matches!(character, ';' | '|' | '&' | '(' | ')' | '<' | '>' | '\n')
}

/// A backslash the shell would remove or reinterpret: any unquoted backslash,
/// or one inside double quotes that escapes the next character.
fn shell_alters_backslash(text: &str) -> bool {
    let mut quote = None;
    let mut chars = text.chars().peekable();
    while let Some(character) = chars.next() {
        match (quote, character) {
            (None, '\\') => return true,
            (None, '\'' | '"') => quote = Some(character),
            (Some('"'), '\\') if matches!(chars.peek(), Some('\\' | '"' | '$' | '`' | '\n')) => {
                return true
            }
            (Some(open), _) if character == open => quote = None,
            _ => {}
        }
    }
    false
}

/// Whether a drive-absolute path is spelled exactly as its canonical path,
/// so case, short names, junctions and dot components remain rejected.
#[cfg(windows)]
pub(crate) fn exact_drive_spelling(text: &str, canonical: &std::path::Path) -> bool {
    let bytes = text.as_bytes();
    bytes.len() >= 3
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\')
        && canonical.as_os_str() == format!(r"\\?\{}", drive_separators(text)).as_str()
}

/// A drive path with each run of separators written as one backslash.
/// Windows resolves `C:\\a\\b` and `C:/a//b` to `C:\a\b`, so this changes
/// only the spelling of a separator, never which directory is named.
#[cfg(any(windows, test))]
fn drive_separators(text: &str) -> String {
    let mut spelled = String::with_capacity(text.len());
    for character in text.chars() {
        if !matches!(character, '/' | '\\') {
            spelled.push(character);
        } else if !spelled.ends_with('\\') {
            spelled.push('\\');
        }
    }
    spelled
}

/// `exact_drive_spelling` for a drive-absolute target that must exist.
#[cfg(windows)]
pub(crate) fn exact_existing_drive_target(target: &str) -> bool {
    std::fs::canonicalize(target).is_ok_and(|canonical| exact_drive_spelling(target, &canonical))
}

/// `exact_drive_spelling` for a drive-absolute target whose deepest names
/// need not be there yet.
///
/// Exact spelling exists to keep a differently cased name, an 8.3 short name
/// and a junction from standing in for the directory the route proved. None
/// of those is a name that is not there: a path Windows cannot resolve has no
/// canonical spelling to differ from, and it names nothing until whoever owns
/// the directory above it creates it. So the part that exists is held to its
/// canonical spelling, and the names below it only have to be ordinary ones.
#[cfg(windows)]
pub(crate) fn exact_drive_target_with_absent_tail(target: &str) -> bool {
    let spelled = drive_separators(target);
    let mut probe = std::path::Path::new(&spelled);
    let mut absent = 0usize;
    loop {
        if let Ok(canonical) = std::fs::canonicalize(probe) {
            return probe
                .to_str()
                .is_some_and(|text| exact_drive_spelling(text, &canonical));
        }
        // A name Windows cannot resolve is still read as a name, so only a
        // plain one may stand below the part that was proved.
        let Some(name) = probe.components().next_back() else {
            return false;
        };
        if !matches!(name, std::path::Component::Normal(_)) {
            return false;
        }
        absent += 1;
        if absent > MAX_ABSENT_NAMES {
            return false;
        }
        let Some(parent) = probe.parent() else {
            return false;
        };
        probe = parent;
    }
}

/// A `-C` to a directory names the one above it, not a tree to create.
#[cfg(windows)]
const MAX_ABSENT_NAMES: usize = 32;

impl<'a> super::PathContext<'a> {
    /// Whether the shell expands `~` to the declared home. The shell reads
    /// its own HOME: the stamped one, or the runtime's when no environment
    /// was stamped.
    pub(crate) fn shell_home_matches_for(
        home_dir: Option<&str>,
        execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    ) -> bool {
        let shell_home = match execution_environment {
            Some(environment) if environment.has_valid_shape() => environment.home.clone(),
            Some(_) => None,
            None => home_variable::runtime_shell_home(),
        };
        let canonical = |path: &str| {
            std::path::Path::new(path)
                .is_absolute()
                .then(|| std::fs::canonicalize(path).ok())
                .flatten()
        };
        // The shell's own spelling is the text `~` expands to. A spelling
        // the shell would split or glob once a variable holding it is used
        // unquoted (`/work/alias extra`) names other paths than the declared
        // home, even when the directory it resolves to is the same, so only a
        // plain literal spelling counts. Windows spells its own HOME with
        // backslash separators (`C:\Users\name`); the shell neither splits
        // nor globs an expanded backslash, and the glob characters stay out.
        let plain = |path: &str| {
            path.chars().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(c, '_' | '.' | '/' | '@' | '%' | '+' | ':' | ',' | '-')
                    || (cfg!(windows) && c == '\\')
            })
        };
        home_dir.zip(shell_home).is_some_and(|(declared, shell)| {
            plain(&shell)
                && canonical(declared).is_some_and(|declared| canonical(&shell) == Some(declared))
        })
    }

    /// `cdpath_unset` is set only from a harness-stamped environment that
    /// declares no CDPATH, so a bare relative `cd` operand cannot be
    /// redirected by a CDPATH search.
    pub(crate) fn for_session(
        home_dir: Option<&'a str>,
        cwd: Option<&'a str>,
        execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    ) -> Self {
        let fields = match execution_environment {
            Some(_) => Self::session_fields(home_dir, cwd, execution_environment),
            None => {
                inherited_session::fields(home_dir, || Self::session_fields(home_dir, cwd, None))
            }
        };
        Self {
            literal_words: &[],
            home_dir,
            cwd,
            cdpath_unset: fields.cdpath_unset,
            rustup_override_absent: fields.rustup_override_absent,
            go_toolchain_inert: fields.go_toolchain_inert,
            cargo_config_inert: fields.cargo_config_inert,
            cargo_compiler_inert: fields.cargo_compiler_inert,
            npm_config_inert: fields.npm_config_inert,
            pip_config_inert: fields.pip_config_inert,
            python_environment_inert: fields.python_environment_inert,
            perl_environment_inert: fields.perl_environment_inert,
            shell_home_matches: fields.shell_home_matches,
            ripgrep_config_absent: fields.ripgrep_config_absent,
            gem_config_absent: fields.gem_config_absent,
            http_config_absent: fields.http_config_absent,
            openssl_config_absent: fields.openssl_config_absent,
            ffreport_absent: fields.ffreport_absent,
            // A session knows its environment, not the command, so the
            // proof that no step creates a filesystem entry is set where a
            // command model is in hand.
            creates_nothing: false,
            psql_environment: fields.psql_environment,
            // Only the hook knows which Guard home it reported.
            guard_home: None,
        }
    }

    fn session_fields(
        home_dir: Option<&str>,
        cwd: Option<&str>,
        execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    ) -> SessionFields {
        let cdpath_unset = execution_environment.is_some_and(|environment| {
            environment.has_valid_shape()
                && !environment
                    .environment_names
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case("CDPATH"))
        });
        // rustup reads these before any toolchain file, and either one can
        // name a toolchain directory. Without a stamped environment, the
        // runtime's own environment is what a probe would inherit.
        let rustup_override_absent = match execution_environment {
            Some(environment) => {
                environment.has_valid_shape()
                    && !environment
                        .environment_names
                        .iter()
                        .any(|name| rustup_selector(name))
            }
            None => !std::env::vars_os()
                .any(|(name, value)| !value.is_empty() && rustup_selector(&name.to_string_lossy())),
        };
        // The go command reads these before it decides which toolchain
        // answers a query: one of them names the toolchain outright, and the
        // rest move where a release it would download comes from, whether it
        // is checked on arrival, and which module cache an already-fetched
        // one is taken from.
        //
        // `XDG_CONFIG_HOME` only moves the stored go environment file, so a
        // value that spells out `~/.config` names the file the proof reads
        // anyway. Its value is stamped rather than only named; a name with no
        // value, or any other directory, keeps the review.
        let go_toolchain_inert = match execution_environment {
            Some(environment) => {
                environment.has_valid_shape()
                    && !environment.environment_names.iter().any(|name| {
                        super::go_toolchain::go_toolchain_selector(name)
                            && !(name.eq_ignore_ascii_case("XDG_CONFIG_HOME")
                                && go_config_home_is_default(
                                    environment.xdg_config_home.as_deref(),
                                    environment.home.as_deref(),
                                ))
                            && !(name.eq_ignore_ascii_case("APPDATA")
                                && environment.appdata_default)
                    })
            }
            None => !std::env::vars_os().any(|(name, value)| {
                let name = name.to_string_lossy();
                // A profile default (the config folder under HOME, the
                // roaming folder under the profile) moves nothing.
                let profile_default = (name.eq_ignore_ascii_case("XDG_CONFIG_HOME")
                    && go_config_home_is_default(
                        value.to_str(),
                        std::env::var("HOME").ok().as_deref(),
                    ))
                    || (name.eq_ignore_ascii_case("APPDATA")
                        && guard_contracts::appdata_default(home_dir, value.to_str()));
                !value.is_empty()
                    && super::go_toolchain::go_toolchain_selector(&name)
                    && !profile_default
            }),
        };
        // Cargo reads its configuration from the environment too, including
        // the default registry, a named registry's index and the credential
        // provider it starts for an index that asks for a token, and
        // `CARGO_HOME` moves the configuration file those settings live in --
        // unless it names the directory Cargo would read anyway, which
        // continuous-integration images and devcontainers export as a matter
        // of course.
        let cargo_config_inert = match execution_environment {
            Some(environment) => {
                environment.has_valid_shape()
                    && !environment.environment_names.iter().any(|name| {
                        cargo_selector(name)
                            && !(name.eq_ignore_ascii_case("CARGO_HOME")
                                && environment.cargo_home_default)
                    })
            }
            None => !std::env::vars_os().any(|(name, value)| {
                let name = name.to_string_lossy();
                !value.is_empty()
                    && cargo_selector(&name)
                    && !(name.eq_ignore_ascii_case("CARGO_HOME")
                        && guard_contracts::cargo_home_default(home_dir, value.to_str()))
            }),
        };
        // `cargo metadata` runs `rustc` to learn the host target, so a
        // variable that names that program, a wrapper around it, or a
        // per-target linker or runner hands the query something to execute
        // even when every registry setting is where Cargo would find it.
        let cargo_compiler_inert = match execution_environment {
            Some(environment) => {
                environment.has_valid_shape()
                    && !environment
                        .environment_names
                        .iter()
                        .any(|name| cargo_compiler_selector(name))
            }
            None => !std::env::vars_os().any(|(name, value)| {
                !value.is_empty() && cargo_compiler_selector(&name.to_string_lossy())
            }),
        };
        let npm_config_inert = match execution_environment {
            Some(environment) => {
                environment.has_valid_shape()
                    && !environment.environment_names.iter().any(|name| {
                        npm_selector(name)
                            && !super::npm_environment::inert_stamped_name(environment, name)
                            && !super::npm_environment::trusted_stamped_loader(
                                environment,
                                name,
                                home_dir,
                                cwd.as_slice(),
                            )
                    })
            }
            None => !std::env::vars_os().any(|(name, value)| {
                let name = name.to_string_lossy();
                !value.is_empty()
                    && npm_selector(&name)
                    && !super::npm_environment::inert_inherited(&name, &value)
            }),
        };
        // pip reads a configuration file and a variable for every option
        // the running subcommand takes, each of which can add the index query
        // or the log file the command itself leaves out. What counts as inert
        // is pip's own surface, so [`super::pip_reads`] reads it.
        let pip_config_inert =
            super::pip_reads::environment_configuration_inert(execution_environment);
        let python_environment_inert =
            super::python_filter::environment_inert(execution_environment);
        let perl_environment_inert =
            super::sed_edits::perl::environment_inert(execution_environment);
        // ripgrep reads RIPGREP_CONFIG_PATH unless the command passes
        // `--no-config`, and ignores it only when it is empty. A stamped
        // environment carries names without values, so any name counts.
        let ripgrep_config_absent = match execution_environment {
            Some(environment) => {
                environment.has_valid_shape()
                    && !environment
                        .environment_names
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(RIPGREP_CONFIG_NAME))
            }
            None => std::env::var_os(RIPGREP_CONFIG_NAME).is_none_or(|value| value.is_empty()),
        };
        // RubyGems reads a second configuration file from `GEMRC`, and `gem`
        // is itself a Ruby program: `RUBYOPT=-r<file>` and `RUBYLIB` load
        // code before the query starts, and `RUBYGEMS_GEMDEPS` activates the
        // gems a dependency file names. `GEM_HOME` and `GEM_PATH` are left
        // out on the ground the Node version managers are left out next
        // door: every rbenv, rvm and chruby shell exports them, and the gems
        // they select are ones the user installed. A stamped environment
        // carries names without values, so any name counts.
        //
        // `XDG_CONFIG_HOME` moves the user `gemrc` the same way: RubyGems
        // falls back to `<config home>/gem/gemrc` when `~/.gemrc` is absent,
        // and its config home is that variable before it is `~/.config`. Its
        // value is stamped rather than only named, so the session that spells
        // out the default path keeps the reading and every other directory
        // loses it.
        let gem_config_absent = match execution_environment {
            Some(environment) => {
                environment.has_valid_shape()
                    && !environment.environment_names.iter().any(|name| {
                        GEM_CONFIG_NAMES
                            .iter()
                            .any(|known| name.eq_ignore_ascii_case(known))
                    })
                    && xdg_config_is_default(
                        environment.xdg_config_home.as_deref(),
                        environment.home.as_deref(),
                    )
            }
            None => {
                GEM_CONFIG_NAMES
                    .iter()
                    .all(|name| std::env::var_os(name).is_none_or(|value| value.is_empty()))
                    && xdg_config_is_default(
                        std::env::var("XDG_CONFIG_HOME").ok().as_deref(),
                        std::env::var("HOME").ok().as_deref(),
                    )
            }
        };
        // HTTPie and xh read a `config.json` whose `default_options` are
        // prepended to every request, and each takes a variable that moves
        // the directory it is read from. A stamped environment carries names
        // without values, so any name counts.
        //
        // `XDG_CONFIG_HOME` moves the same file: HTTPie reads its directory
        // under that base before falling back to `~/.config`, and `xh` reaches
        // the platform directory through it on Linux. Its value is stamped
        // rather than only named, so the session that spells out the default
        // path keeps the reading and every other directory loses it.
        let http_config_absent = match execution_environment {
            Some(environment) => {
                environment.has_valid_shape()
                    && !environment.environment_names.iter().any(|name| {
                        HTTP_CONFIG_NAMES
                            .iter()
                            .any(|known| name.eq_ignore_ascii_case(known))
                    })
                    && xdg_config_is_default(
                        environment.xdg_config_home.as_deref(),
                        environment.home.as_deref(),
                    )
            }
            None => {
                HTTP_CONFIG_NAMES
                    .iter()
                    .all(|name| std::env::var_os(name).is_none_or(|value| value.is_empty()))
                    && xdg_config_is_default(
                        std::env::var("XDG_CONFIG_HOME").ok().as_deref(),
                        std::env::var("HOME").ok().as_deref(),
                    )
            }
        };
        // OpenSSL reads its configuration from `OPENSSL_CONF`, and that file
        // can load a provider or engine from `OPENSSL_MODULES` or
        // `OPENSSL_ENGINES`. The default file is the system one. A stamped
        // environment carries names without values, so any name counts.
        let openssl_config_absent = match execution_environment {
            Some(environment) => {
                environment.has_valid_shape()
                    && !environment.environment_names.iter().any(|name| {
                        OPENSSL_CONFIG_NAMES
                            .iter()
                            .any(|known| name.eq_ignore_ascii_case(known))
                    })
            }
            None => OPENSSL_CONFIG_NAMES
                .iter()
                .all(|name| std::env::var_os(name).is_none_or(|value| value.is_empty())),
        };
        // `ffprobe` writes a report file whenever `FFREPORT` is set, the way
        // `-report` does. A stamped environment carries names without
        // values, so the name alone counts.
        let ffreport_absent = match execution_environment {
            Some(environment) => {
                environment.has_valid_shape()
                    && !environment
                        .environment_names
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case("FFREPORT"))
            }
            // FFmpeg checks that the variable exists, so an empty value
            // still writes a report.
            None => std::env::var_os("FFREPORT").is_none(),
        };
        let shell_home_matches = Self::shell_home_matches_for(home_dir, execution_environment);
        let psql_environment =
            super::safe_scalar::psql_environment(execution_environment, shell_home_matches);
        SessionFields {
            cdpath_unset,
            rustup_override_absent,
            go_toolchain_inert,
            cargo_config_inert,
            cargo_compiler_inert,
            npm_config_inert,
            pip_config_inert,
            python_environment_inert,
            perl_environment_inert,
            shell_home_matches,
            ripgrep_config_absent,
            gem_config_absent,
            http_config_absent,
            openssl_config_absent,
            ffreport_absent,
            psql_environment,
        }
    }
}

/// What a session's environment settles before any command is read.
#[derive(Clone, Copy)]
pub(super) struct SessionFields {
    cdpath_unset: bool,
    rustup_override_absent: bool,
    go_toolchain_inert: bool,
    cargo_config_inert: bool,
    cargo_compiler_inert: bool,
    npm_config_inert: bool,
    pip_config_inert: bool,
    python_environment_inert: bool,
    perl_environment_inert: bool,
    shell_home_matches: bool,
    ripgrep_config_absent: bool,
    gem_config_absent: bool,
    http_config_absent: bool,
    openssl_config_absent: bool,
    ffreport_absent: bool,
    psql_environment: super::PsqlEnvironment,
}

const RIPGREP_CONFIG_NAME: &str = "RIPGREP_CONFIG_PATH";
const OPENSSL_CONFIG_NAMES: [&str; 4] = [
    "OPENSSL_CONF",
    "OPENSSL_CONF_INCLUDE",
    "OPENSSL_MODULES",
    "OPENSSL_ENGINES",
];

/// The variables that hand a RubyGems query configuration or code.
const GEM_CONFIG_NAMES: [&str; 4] = ["GEMRC", "RUBYOPT", "RUBYLIB", "RUBYGEMS_GEMDEPS"];

/// The variables HTTPie and `xh` read their configuration directory from.
const HTTP_CONFIG_NAMES: [&str; 2] = ["HTTPIE_CONFIG_DIR", "XH_CONFIG_DIR"];

/// Whether an inherited `XDG_CONFIG_HOME` still names the directory
/// [`super::http_reads`] and [`super::gem_reads`] open.
///
/// An absent or empty value leaves each of those programs on `~/.config`,
/// and a value that spells that same directory out names it too. Anywhere
/// else is a configuration this proof never read, and a home it cannot place
/// leaves nothing to compare the value against.
fn xdg_config_is_default(value: Option<&str>, home: Option<&str>) -> bool {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return true;
    };
    let Some(home) = home else {
        return false;
    };
    let default = std::path::Path::new(home).join(".config");
    let value = std::path::Path::new(value);
    value == default
        || std::fs::canonicalize(value)
            .ok()
            .zip(std::fs::canonicalize(&default).ok())
            .is_some_and(|(value, default)| value == default)
}

/// Whether a set `XDG_CONFIG_HOME` names `~/.config`, where
/// [`super::go_toolchain`] already reads the stored go environment file.
///
/// Unlike [`xdg_config_is_default`], an absent value does not count: the
/// variable is known to be set, so a value this proof cannot see could name
/// any directory.
fn go_config_home_is_default(value: Option<&str>, home: Option<&str>) -> bool {
    value.is_some_and(|value| !value.is_empty()) && xdg_config_is_default(value, home)
}

fn rustup_selector(name: &str) -> bool {
    name.eq_ignore_ascii_case("RUSTUP_TOOLCHAIN")
        || name.eq_ignore_ascii_case("RUSTUP_HOME")
        // A channel a toolchain file names is downloaded on first use, and
        // these two name where from.
        || name.eq_ignore_ascii_case("RUSTUP_DIST_SERVER")
        || name.eq_ignore_ascii_case("RUSTUP_UPDATE_ROOT")
}

/// The settings Cargo reads that can move where a query goes or what it runs.
///
/// Every setting a `.cargo/config.toml` carries has a variable spelling, so
/// `CARGO_REGISTRY_DEFAULT` picks the registry a query contacts,
/// `CARGO_REGISTRIES_<NAME>_INDEX` names its index and
/// `CARGO_REGISTRIES_<NAME>_CREDENTIAL_PROVIDER` names the program Cargo runs
/// when that index asks for a token. `CARGO_HTTP_*` and `CARGO_NET_*` decide
/// the transport that reaches it, down to the proxy and the certificate
/// store, and `CARGO_NET_GIT_FETCH_WITH_CLI` starts `git` to do the fetching.
/// `CARGO_HOME` moves the file all of them also live in, `CARGO_UNSTABLE_*`
/// turns on behaviour no stable setting describes, and an `[alias]` entry is
/// read from the environment too.
///
/// The rest of the prefix is the build: `CARGO_PROFILE_*`, `CARGO_BUILD_*`,
/// `CARGO_TERM_*`, `CARGO_TARGET_DIR`, `CARGO_INCREMENTAL`. A registry query
/// compiles nothing, and continuous integration and ordinary shells export
/// those freely, so reading them as configuration would take the whole
/// reading away on most machines that have Rust installed at all.
fn cargo_selector(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    name == "CARGO_HOME"
        || [
            "CARGO_ALIAS_",
            "CARGO_CREDENTIAL_",
            "CARGO_HTTP_",
            "CARGO_NET_",
            "CARGO_REGISTRIES_",
            "CARGO_REGISTRY_",
            "CARGO_UNSTABLE_",
        ]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// The variables that name the program Cargo starts for the compiler side of
/// a manifest query. `cargo metadata` asks `rustc` for the host target before
/// it prints anything, and `RUSTC`, `RUSTC_WRAPPER`,
/// `RUSTC_WORKSPACE_WRAPPER` and their `CARGO_BUILD_` spellings each name the
/// executable it runs for that answer. A `[target.<triple>]` linker or runner
/// names one the same way, which is why the manifest proof reads the `build`
/// and `target` configuration tables; the environment spells the same
/// settings and has to be read with them. `RUST_TARGET_PATH` is where `rustc`
/// looks for a target specification file when the configured target is not
/// one it builds in, so a target name could otherwise reach a file the
/// workspace wrote.
///
/// Only the names that carry a program are read. `CARGO_TARGET_DIR`,
/// `CARGO_BUILD_TARGET` and `CARGO_BUILD_JOBS` describe where output goes,
/// which triple is wanted and how much of the machine to use. Ordinary shells
/// and continuous-integration images export those, and none of them hands
/// Cargo something to execute.
fn cargo_compiler_selector(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    [
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        "RUST_TARGET_PATH",
    ]
    .contains(&name.as_str())
        || (name.starts_with("CARGO_TARGET_")
            && (name.ends_with("_LINKER") || name.ends_with("_RUNNER")))
}

/// npm reads every `npm_config_*` variable as configuration, including the
/// registry and the paths of its other config files. Node reads the rest
/// before npm's own code runs, and `NODE_TLS_REJECT_UNAUTHORIZED=0` turns off
/// certificate checks. `NODE_EXTRA_CA_CERTS` only adds to the trusted set,
/// usually for a company's TLS-inspecting proxy that already sees all of the
/// user's traffic; it leaves the registry where it was, and the agent's own
/// command cannot set the hook's environment.
fn npm_selector(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    // pnpm no longer reads npm's spelling and takes `pnpm_config_*` for the
    // same settings, so `pnpm_config_registry` moves the registry exactly as
    // `npm_config_registry` does.
    upper.starts_with("NPM_CONFIG_")
        || upper.starts_with("PNPM_CONFIG_")
        || matches!(
            upper.as_str(),
            "NODE_OPTIONS"
                | "NODE_PATH"
                | "NODE_TLS_REJECT_UNAUTHORIZED"
                | "LD_PRELOAD"
                | "LD_LIBRARY_PATH"
                | "DYLD_INSERT_LIBRARIES"
                | "DYLD_LIBRARY_PATH"
        )
}

#[cfg(test)]
mod tests {
    use super::{
        cargo_compiler_selector, drive_separators, shell_alters_backslash, xdg_config_is_default,
    };

    #[test]
    fn only_the_cargo_variables_that_name_a_program_are_read_as_the_compiler() {
        for name in [
            "RUSTC",
            "rustc_wrapper",
            "RUSTC_WORKSPACE_WRAPPER",
            "CARGO_BUILD_RUSTC",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
            "CARGO_TARGET_AARCH64_APPLE_DARWIN_RUNNER",
            "RUST_TARGET_PATH",
        ] {
            assert!(cargo_compiler_selector(name), "{name}");
        }
        // These describe where output goes, which triple is wanted and how
        // much of the machine to use. Ordinary shells export them and none
        // hands Cargo something to execute.
        for name in [
            "CARGO_TARGET_DIR",
            "CARGO_BUILD_TARGET",
            "CARGO_BUILD_TARGET_DIR",
            "CARGO_BUILD_JOBS",
            "RUSTC_VERSION",
            "RUSTUP_TOOLCHAIN",
        ] {
            assert!(!cargo_compiler_selector(name), "{name}");
        }
    }

    #[test]
    fn repeated_drive_separators_spell_one_backslash() {
        assert_eq!(
            drive_separators(r"C:\\Users\\a\\project"),
            r"C:\Users\a\project"
        );
        assert_eq!(
            drive_separators("C:/Users//a/project"),
            r"C:\Users\a\project"
        );
        assert_eq!(drive_separators(r"C:\Users\a"), r"C:\Users\a");
        // Case, dot components and short names are untouched, so they still
        // fail the exact comparison against the canonical path.
        assert_eq!(
            drive_separators(r"c:\\users\\..\\PROGRA~1"),
            r"c:\users\..\PROGRA~1"
        );
    }

    /// A `git -C` into a directory that is not there can only print
    /// `fatal:`, so the route is admitted, but the drive-absolute proof used
    /// to demand a canonical spelling the path cannot have while it does not
    /// exist. Every such route was reviewed on Windows and allowed on unix.
    /// The part that does exist is still held to its canonical spelling.
    #[cfg(windows)]
    #[test]
    fn an_absent_tail_keeps_the_proof_on_the_part_that_exists() {
        use super::exact_drive_target_with_absent_tail as absent_tail;

        let root = std::env::temp_dir().join(format!(
            "guard-absent-tail-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
        std::fs::create_dir_all(root.join("Code")).unwrap();
        let canonical = std::fs::canonicalize(&root).unwrap();
        let spelled = canonical
            .to_str()
            .unwrap()
            .strip_prefix(r"\\?\")
            .unwrap()
            .to_owned();

        assert!(absent_tail(&format!(r"{spelled}\Code")));
        // The directory that is not there, which is the whole point.
        assert!(absent_tail(&format!(r"{spelled}\Code\not-cloned-yet")));
        assert!(absent_tail(&format!("{spelled}/Code/not-cloned-yet")));
        assert!(absent_tail(&format!(r"{spelled}\Code\not-cloned-yet\web")));
        // A name that is not there is still a name: nothing but a plain one
        // may stand below the part that was proved.
        assert!(!absent_tail(&format!(r"{spelled}\Code\..\Code")));
        assert!(!absent_tail(&format!(r"{spelled}\Code\absent\..")));
        // The part that does exist keeps its exact spelling.
        assert!(!absent_tail(&format!(
            r"{}\CODE\not-cloned-yet",
            spelled.to_uppercase()
        )));
        // A `-C` names one directory, not a tree to create.
        let deep = "\\absent".repeat(super::MAX_ABSENT_NAMES + 1);
        assert!(!absent_tail(&format!("{spelled}{deep}")));
        // A relative target never reaches this proof; it answers for nothing.
        assert!(!absent_tail("Code/not-cloned-yet"));

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_moved_xdg_base_is_not_the_directory_the_http_proof_reads() {
        let home = tempfile::tempdir().expect("temp home");
        let home_text = home.path().to_str().expect("utf-8 home");
        let default = home.path().join(".config");
        std::fs::create_dir_all(&default).expect("default directory");

        assert!(xdg_config_is_default(None, Some(home_text)));
        assert!(xdg_config_is_default(Some(""), Some(home_text)));
        assert!(xdg_config_is_default(default.to_str(), Some(home_text)));
        // The same directory reached through a trailing component the shell
        // leaves in the value.
        assert!(xdg_config_is_default(
            default.join("..").join(".config").to_str(),
            Some(home_text)
        ));

        let moved = tempfile::tempdir().expect("temp config");
        assert!(!xdg_config_is_default(
            moved.path().to_str(),
            Some(home_text)
        ));
        // A home the stamp does not carry leaves nothing to compare against.
        assert!(!xdg_config_is_default(default.to_str(), None));
    }

    /// A session that moved `XDG_CONFIG_HOME` moved the `gemrc` RubyGems
    /// falls back to when `~/.gemrc` is absent, so the RubyGems reading is
    /// no longer proved. The gem field used to read only the four `GEM_`
    /// and `RUBY` names, which left that redirect out.
    #[test]
    fn a_moved_config_home_takes_the_gem_reading_with_it() {
        let home = tempfile::tempdir().expect("temp home");
        let home_text = home.path().to_str().expect("home text").to_owned();
        let moved = tempfile::tempdir().expect("temp config");
        let environment = |xdg: Option<&str>| guard_contracts::GuardExecutionEnvironmentV1 {
            path: "/usr/bin".to_owned(),
            environment_names: vec!["HOME".to_owned(), "PATH".to_owned()],
            environment_digest: "0".repeat(64),
            home: Some(home_text.clone()),
            xdg_config_home: xdg.map(str::to_owned),
            ..Default::default()
        };

        let inherited = environment(None);
        let context =
            crate::pretool::PathContext::for_session(Some(&home_text), None, Some(&inherited));
        assert!(context.gem_config_absent);

        let redirected = environment(moved.path().to_str());
        let context =
            crate::pretool::PathContext::for_session(Some(&home_text), None, Some(&redirected));
        assert!(!context.gem_config_absent);
    }

    #[test]
    fn only_backslashes_the_shell_keeps_are_accepted() {
        assert!(!shell_alters_backslash(r"cd 'C:\Users\a b' && mkdir out"));
        assert!(!shell_alters_backslash(r#"cd "C:\Users\a" && mkdir out"#));
        assert!(!shell_alters_backslash(r#"cd 'C:\a"b'"#));
        assert!(shell_alters_backslash(r"cd C:\Users\a && mkdir out"));
        assert!(shell_alters_backslash(r#"cd "C:\\Users""#));
        assert!(shell_alters_backslash(r#"cd "C:\Users\$HOME""#));
        assert!(shell_alters_backslash(r"cd 'C:\a' && echo \x"));
    }
}

#[cfg(test)]
#[path = "tests_relative_cd.rs"]
mod tests_relative_cd;

#[cfg(test)]
#[path = "tests_relative_cd_windows.rs"]
mod tests_relative_cd_windows;

#[cfg(all(test, unix))]
#[path = "tests_shell_home_spelling.rs"]
mod tests_shell_home_spelling;

#[cfg(all(test, windows))]
#[path = "tests_shell_home_spelling_windows.rs"]
mod tests_shell_home_spelling_windows;

/// The runtime's own environment, read once for every command one batch
/// evaluates.
///
/// A session with no stamped environment inherits the runtime's, and reading
/// it walks every variable the process holds several times over. That
/// environment, and the home it is checked against, are the same for every
/// command a batch carries, so inside [`scope`] the first command's reading
/// is reused by the rest. Outside a scope every call reads afresh.
pub mod inherited_session {
    use std::cell::RefCell;

    use super::SessionFields;

    /// Each home a batch has read, with what its environment settled.
    type Readings = Vec<(Option<String>, SessionFields)>;

    thread_local! {
        static READINGS: RefCell<Option<Readings>> = const { RefCell::new(None) };
    }

    /// Run `body` with the inherited environment read at most once per home.
    pub fn scope<R>(body: impl FnOnce() -> R) -> R {
        struct Restore(Option<Readings>);
        impl Drop for Restore {
            fn drop(&mut self) {
                let previous = self.0.take();
                READINGS.with(|readings| *readings.borrow_mut() = previous);
            }
        }
        let previous = READINGS.with(|readings| readings.borrow_mut().replace(Vec::new()));
        let _restore = Restore(previous);
        body()
    }

    pub(super) fn fields(
        home_dir: Option<&str>,
        read: impl FnOnce() -> SessionFields,
    ) -> SessionFields {
        let known = READINGS.with(|readings| {
            readings.borrow().as_ref().map(|readings| {
                readings
                    .iter()
                    .find(|(home, _)| home.as_deref() == home_dir)
                    .map(|(_, fields)| *fields)
            })
        });
        match known {
            Some(Some(fields)) => fields,
            Some(None) => {
                let fields = read();
                READINGS.with(|readings| {
                    if let Some(readings) = readings.borrow_mut().as_mut() {
                        readings.push((home_dir.map(str::to_owned), fields));
                    }
                });
                fields
            }
            None => read(),
        }
    }

    #[cfg(test)]
    mod tests {
        use std::cell::Cell;

        use super::{fields, scope};
        use crate::pretool::PathContext;

        fn counted(reads: &Cell<usize>, home: Option<&str>) {
            fields(home, || {
                reads.set(reads.get() + 1);
                PathContext::session_fields(home, None, None)
            });
        }

        #[test]
        fn a_batch_reads_the_inherited_environment_once_per_home() {
            let reads = Cell::new(0);
            counted(&reads, Some("/home/a"));
            counted(&reads, Some("/home/a"));
            assert_eq!(reads.get(), 2, "outside a batch every session reads afresh");
            scope(|| {
                counted(&reads, Some("/home/a"));
                counted(&reads, Some("/home/a"));
                counted(&reads, Some("/home/b"));
                counted(&reads, None);
                counted(&reads, None);
                scope(|| counted(&reads, Some("/home/a")));
                counted(&reads, Some("/home/b"));
            });
            assert_eq!(
                reads.get(),
                2 + 4,
                "one reading per home, and a nested batch starts its own"
            );
            counted(&reads, Some("/home/a"));
            assert_eq!(reads.get(), 7, "the batch's readings end with it");
        }
    }
}
