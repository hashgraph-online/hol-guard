//! Whether a program's source needs the network or names a credential
//! store, however it reached the interpreter: a script file, or text fed on
//! standard input.

use super::{code_lines, python_network, Language, CREDENTIAL_STORE, NODE_NETWORK};
use std::path::Path;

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
/// (`host_reach`), itself or through a local module. The sandbox withholds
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
        found.names_network || found.credential_store || found.host_reach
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
            || found.host_reach
    })
}

/// Whether `command` is Python fed on standard input whose only reach past
/// the workspace is code loaded under a computed name, or what the text of a
/// local module it imports says (code run from a string, a string that names
/// a path), with every local module read. The program's own text is held to
/// the computed name alone.
pub(in crate::pretool) fn text_reaches_host_only_by_computed_import_or_library_text(
    command: &str,
    context: crate::pretool::PathContext<'_>,
) -> bool {
    assessed(command, context, |found| {
        found.host_reach && !found.host_reach_beyond_library_text
    })
}

fn assessed(
    command: &str,
    context: crate::pretool::PathContext<'_>,
    needs: impl Fn(&super::Findings) -> bool,
) -> bool {
    crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    })
    .is_ok_and(|model| super::assess(&model, context).iter().any(needs))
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
pub(in crate::pretool) fn shell_source_clean(text: &str, network_clients: &[&str]) -> bool {
    // `python3 -c 'import urllib.request; ...'` starts its import after a
    // quote or a semicolon, so each such piece is read as its own line too.
    let pieces = text.replace(['\'', '"', ';', '`'], "\n");
    // The shell drops the backslashes of `node -e "require(\"https\")"`
    // before the interpreter reads the code.
    let unescaped = text.replace('\\', "");
    let words = || {
        text.split(|c: char| c.is_whitespace() || ";&|()<>`$'\"{}=#".contains(c))
            .filter(|word| !word.is_empty())
    };
    !CREDENTIAL_STORE.is_match(text)
        && !python_network(text)
        && !python_network(&pieces)
        && !python_network(&unescaped)
        && !NODE_NETWORK.is_match(text)
        && !NODE_NETWORK.is_match(&unescaped)
        // A file the script reads by a credential name, such as
        // `brand-github-token.txt`, keeps the review the read itself earns.
        && !words().any(|word| guard_secure_fs::credential_named_path(Path::new(word)))
        && !words()
            .map(|word| word.rsplit('/').next().unwrap_or(word))
            // `ruby3.1` and `perl5.34` are the interpreters themselves.
            .map(|word| word.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.'))
            .any(|word| network_clients.contains(&word) || UNSCREENED_INTERPRETERS.contains(&word))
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
