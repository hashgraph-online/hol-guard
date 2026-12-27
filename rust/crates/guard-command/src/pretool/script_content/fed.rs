//! Whether a program's source needs the network or names a credential
//! store, however it reached the interpreter: a script file, or text fed on
//! standard input.

use super::{
    code_lines, constant_import, python_imports, python_network, python_search_paths, Language,
    CREDENTIAL_STORE, NODE_NETWORK, PYTHON_IMPORT,
};
use regex::Regex;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Whether `source` needs neither the network nor a credential store, the
/// bar a script launched in the workspace sandbox has to meet.
pub(in crate::pretool) fn source_clean(language: Language, source: &str) -> bool {
    let code = code_lines(language, source);
    let network = match language {
        Language::Python => python_network(&code),
        Language::Node => NODE_NETWORK.is_match(&code),
    };
    !network && !CREDENTIAL_STORE.is_match(&code)
}

/// Whether the Python program that is the first of `sources` imports a module,
/// with a statement or a call that names it (`__import__('helper')`).
/// After a directory change the scan has no folder to look for it in, so what
/// that module does is unread.
pub(super) fn imports(sources: &[String]) -> bool {
    sources.first().is_some_and(|source| {
        let code = code_lines(Language::Python, source);
        PYTHON_IMPORT.is_match(&code) || constant_import::names(&code).next().is_some()
    })
}

/// Whether the Python text in `command` imports a module that `root` has and
/// a run in `folder` does not find there. Such a program gets that module from
/// a place neither folder shows, such as an installed copy. The shell text
/// around the program is read too, which can only find more imports.
///
/// The run finds a module below `folder` or, when `launch` is that one program
/// alone, below a folder its own `PYTHONPATH` names. In a chain the setting
/// belongs to one link and not to the others, so it adds nothing there.
pub(in crate::pretool) fn imports_only_from(
    command: &str,
    launch: &str,
    root: &Path,
    folder: &Path,
) -> bool {
    let mut places = vec![folder.to_path_buf()];
    if python_alone(launch, Some(folder)) {
        places.extend(python_search_paths::search_paths(launch.trim(), folder).directories);
    }
    [command, &code_lines(Language::Python, command)]
        .into_iter()
        .any(|text| {
            let found: BTreeSet<PathBuf> = places
                .iter()
                .flat_map(|place| {
                    python_imports(text, place, place)
                        .into_iter()
                        .filter_map(|file| module_below(&file, place))
                })
                .collect();
            python_imports(text, root, root)
                .iter()
                .any(|file| module_below(file, root).is_none_or(|module| !found.contains(&module)))
        })
}

/// The module `file` holds as a path below `place`: `pkg/sub` for both
/// `pkg/sub.py` and `pkg/sub/__init__.py`. Nothing for a file elsewhere.
fn module_below(file: &Path, place: &Path) -> Option<PathBuf> {
    let name = file.strip_prefix(place).ok()?;
    if name.ends_with("__init__.py") {
        name.parent().map(Path::to_path_buf)
    } else {
        Some(name.with_extension(""))
    }
}

/// Whether the projected command is only the Python interpreter, or that
/// interpreter piped to `tee` with plain file operands. A program that does
/// more than builtins can is held to the script-file bar only there: chained
/// to other commands it could prepare what they run, so a chain keeps the
/// builtin-only bar.
pub(in crate::pretool) fn python_alone(
    projected: &str,
    workspace: Option<&std::path::Path>,
) -> bool {
    let (head, tail) = match projected.split_once('|') {
        Some((head, tail)) => (head, Some(tail.trim())),
        None => (projected, None),
    };
    // A `PYTHONPATH` naming workspace directories only widens the import path.
    let head = crate::native_command_controls::without_local_pythonpath(head.trim(), workspace);
    crate::native_command_controls::python_stdin(head)
        && tail.is_none_or(|tail| {
            tail.strip_prefix("tee ").is_some_and(|files| {
                !files.trim().is_empty()
                    && !files.contains(|c: char| ";&|<>$`(){}\n\\'\"*?[~".contains(c))
            })
        })
}

/// Whether a program the POSIX shell text `command` launches names a network
/// client or a credential store, counting the local modules it imports, or is
/// Python fed on standard input that reaches past the workspace
/// (`host_reach`), itself or by what a local module it imports does. What such
/// a module's text only says (`re.compile`, a mention of `builtins`) is left
/// out: `python -c` with the same program already runs in the same sandbox,
/// so holding the fed spelling alone bought no protection. The program's own
/// text beside such a module is held to the computed name alone, as that
/// spelling's is. The sandbox withholds
/// the first two and does not take the third away, so a program that does
/// any of them keeps the review of the text as sent. Only a client the
/// program names counts (`names_network`), as for inline source
/// ([`super::keeps_network_review`]): one it could reach only through a
/// computed lookup gets no network in the sandbox either.
pub(in crate::pretool) fn text_needs_withheld(
    command: &str,
    context: crate::pretool::PathContext<'_>,
) -> bool {
    assessed(command, context, |found| {
        found.names_network || found.credential_store || found.host_reach_kept
    })
}

/// [`text_needs_withheld`] with the local-port grant: a program whose only
/// network use is serving the ports the sandbox opens to it
/// (`found.loopback`) runs there, as it does without its settings.
pub(in crate::pretool) fn text_needs_withheld_past_loopback(
    command: &str,
    context: crate::pretool::PathContext<'_>,
) -> bool {
    assessed(command, context, |found| {
        (found.names_network && found.loopback.is_none())
            || found.credential_store
            || found.host_reach_kept
    })
}

/// Whether `command` is Python fed on standard input whose only reach past
/// the workspace is code loaded under a computed name, or what the text of a
/// local module it imports says (code run from a string, a string that is
/// only a symbol, such as `"~"`), with every local module read. The program's
/// own text is held to the computed name alone.
pub(in crate::pretool) fn text_reaches_host_only_by_computed_import_or_library_text(
    command: &str,
    context: crate::pretool::PathContext<'_>,
) -> bool {
    assessed(command, context, |found| {
        found.host_reach && !found.host_reach_beyond_library_symbols
    })
}

/// Whether `command` is Python fed on standard input that reaches nothing
/// past the workspace, itself or through a local module it imports. A command
/// that cannot be read as such a program does not pass.
pub(in crate::pretool) fn stays_in_workspace(
    command: &str,
    context: crate::pretool::PathContext<'_>,
) -> bool {
    findings(command, context)
        .is_some_and(|found| !found.is_empty() && found.iter().all(|found| !found.host_reach))
}

/// Whether each Python or Node program `command` spells out, inline or on
/// standard input, does no more than compute, read and write files in the
/// folder it runs in, with every module it imports read. Such a program
/// removes, moves and links nothing, starts no program and names no place past
/// the workspace. `None` when the command spells out no program.
pub(in crate::pretool) fn only_reads_and_writes_here(
    command: &str,
    context: crate::pretool::PathContext<'_>,
) -> Option<bool> {
    let Some(model) = parsed(command) else {
        return Some(false);
    };
    let found = super::assess_programs(&model, context, false);
    (!found.is_empty()).then(|| {
        found.iter().all(|program| {
            !program.host_reach && !super::entry_harm::holds_beyond_writes_here(program, context)
        })
    })
}

fn assessed(
    command: &str,
    context: crate::pretool::PathContext<'_>,
    needs: impl Fn(&super::Findings) -> bool,
) -> bool {
    findings(command, context).is_some_and(|found| found.iter().any(needs))
}

/// What each program `command` launches does, or `None` when the command
/// cannot be parsed.
fn findings(
    command: &str,
    context: crate::pretool::PathContext<'_>,
) -> Option<Vec<super::Findings>> {
    parsed(command).map(|model| super::assess(&model, context))
}

pub(in crate::pretool) fn parsed(command: &str) -> Option<crate::CanonicalCommandV1> {
    crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    })
    .ok()
}

/// Whether a shell script's `text` names none of `network_clients` anywhere
/// and names no credential store: the bar a shell script outside the
/// workspace has to meet before the sandbox may read it. The sandbox, not this
/// screen, bounds what the script can reach, exactly as it does for a script in
/// the workspace; the screen keeps the review a user expects for a script that
/// visibly fetches or reads keys. Words are read without regard to quoting or
/// comments, so a client named only in a comment or a string keeps it too.
/// Python or Node code the script carries inline (`python3 -c`, a heredoc,
/// `node -e`) is held to the same network screens as a script file, and an
/// interpreter whose network calls those screens do not read keeps the review.
/// A git command that discards work keeps the review too: the sandbox lets the
/// script write the workspace, so it could not undo the loss.
pub(in crate::pretool) fn shell_source_clean(text: &str, network_clients: &[&str]) -> bool {
    // The shell joins continued lines and adjacent quoted fragments before a
    // command or an interpreter sees them, so `brand-to''ken.txt` and
    // `python3 -c 'im''port socket'` are read with those marks removed. The
    // code after `-c` then starts its own line, as the import screen expects.
    let unescaped = text.replace("\\\n", "").replace('\\', "");
    let joined = unescaped.replace(['\'', '"'], "");
    let inline = INLINE_CODE_FLAG
        .replace_all(&joined, "\n")
        .replace(';', "\n");
    // `python3 -c 'import urllib.request; ...'` starts its import after a
    // quote or a semicolon, so each such piece is read as its own line too.
    let pieces = text.replace(['\'', '"', ';', '`'], "\n");
    !CREDENTIAL_STORE.is_match(text)
        && !CREDENTIAL_STORE.is_match(&joined)
        && ![text, &pieces, &unescaped, &inline]
            .into_iter()
            .any(python_network)
        && !NODE_NETWORK.is_match(text)
        && !NODE_NETWORK.is_match(&unescaped)
        && !names_withheld_word(text, network_clients)
        && !names_withheld_word(&joined, network_clients)
        && !super::destructive_git::shell_text_spells_destructive_git(text)
}

/// The option that hands an interpreter inline code, alone (`-c`) or at the
/// end of a cluster (`-Ic`), with the space after it.
static INLINE_CODE_FLAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)(?:^|\s)-[A-Za-z]*c\s*").unwrap());

/// Whether a word of `text` names a file by a credential name, such as
/// `brand-github-token.txt`, one of `network_clients`, or an interpreter whose
/// code is not screened. `ruby3.1` and `perl5.34` are the interpreters.
fn names_withheld_word(text: &str, network_clients: &[&str]) -> bool {
    text.split(|c: char| c.is_whitespace() || ";&|()<>`$'\"{}=#".contains(c))
        .filter(|word| !word.is_empty())
        .any(|word| {
            let program = word.rsplit('/').next().unwrap_or(word);
            let program = program.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
            guard_secure_fs::credential_named_path(Path::new(word))
                || network_clients.contains(&program)
                || UNSCREENED_INTERPRETERS.contains(&program)
        })
}

/// Interpreters a shell script can hand inline code to whose network calls
/// no screen here reads.
const UNSCREENED_INTERPRETERS: &[&str] = &[
    "perl",
    "ruby",
    "php",
    "lua",
    "tclsh",
    "wish",
    "Rscript",
    "osascript",
    "jshell",
    "groovy",
];

impl super::Findings {
    /// Adds what one screened source does past the workspace: the program's
    /// `own` text in full, or a local module it imports.
    pub(super) fn add_host_reach(&mut self, own: bool, screened: &super::screen_cache::Screened) {
        let (beyond, past_symbols) = if own {
            let beyond = screened.host_reach_beyond_dynamic_code;
            (beyond, beyond)
        } else {
            (
                screened.host_reach_beyond_library_text,
                screened.host_reach_beyond_library_symbols,
            )
        };
        self.host_reach |= screened.host_reach;
        self.host_reach_beyond_dynamic_code |= screened.host_reach_beyond_dynamic_code;
        self.host_reach_beyond_library_symbols |= past_symbols;
        if own {
            self.own_reach_beyond_dynamic_code = beyond;
        }
        // `beyond` alone is stricter in places (`re.compile` in any text), so
        // it only narrows what `host_reach` found, never adds to it.
        self.host_reach_kept |=
            screened.host_reach && (own || beyond || self.own_reach_beyond_dynamic_code);
    }

    /// Counts a local module nobody read as one that reaches the host.
    pub(super) fn mark_unread(&mut self) {
        self.host_reach = true;
        self.host_reach_beyond_dynamic_code = true;
        self.host_reach_beyond_library_symbols = true;
        self.host_reach_kept = true;
        self.own_reach_beyond_dynamic_code = true;
    }
}
