//! Programs whose only reach past the workspace is a module imported under
//! a computed name (`import_module(name)`), which the read-only evaluation
//! sandbox contains, or what the text of a library the program imports says
//! (`python_reaches_host_beyond_library_text`,
//! `python_reaches_host_beyond_library_symbols`).

use std::sync::LazyLock;

use regex::Regex;

use super::super::{code_line_views, Language};
use super::places::names_place;
use super::signals::names_a_signal;
use super::Graph;

/// Code run from a string, which may do anything at all: `eval`, `exec`,
/// `__import__` or `compile` named anywhere and on any receiver, not only
/// called, so an alias (`f = eval`, `run = m.eval`) or a name in a string
/// (`globals()['eval']`) counts, and any reference to `builtins`
/// (`getattr(builtins, 'eval')`).
static CODE_FROM_STRING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?m)(?:^|[^\w])(?:eval|exec|__import__|compile)\b",
        r"|\b(?:builtins|__builtins__)\b",
    ))
    .unwrap()
});

/// Like [`super::python_reaches_host`], leaving out only modules imported under a
/// computed name (`import_module(name)`): what remains is a host module, a
/// signal, a git config write, a path outside the workspace, or code run from
/// a string (`eval`, `exec`, `__import__`, `compile`) outside docstring
/// prose no source reads back. Because a computed
/// import may hand back `os` under any name, a signal method named on any
/// receiver also remains.
pub(in crate::pretool) fn python_reaches_host_beyond_dynamic_code(
    source: &str,
    graph: &Graph,
) -> bool {
    let source = super::workspace::localize(source, &graph.workspace);
    let views = code_line_views(Language::Python, &source);
    let code = views.join("\n");
    super::reaches_beyond_dynamic_code(&code, &views, graph)
        || names_a_signal(&source)
        || names_a_signal(&code)
        || CODE_FROM_STRING.is_match(&super::fold::ascii(
            &super::super::constant_import::without_constant_imports(
                &runnable(&code, graph),
                graph.imports_unshadowed,
            ),
        ))
}

/// Like [`python_reaches_host_beyond_dynamic_code`] for the source of a local
/// module the program imports rather than the program's own text: what such a
/// module's text says is left out, as `python -c` leaves it out, so only what
/// it does remains. The words that name code run from a string (`builtins`,
/// `eval`, `compile`, as in `re.compile`), and a docstring's markup (a
/// `.. versionadded::` marker, kept as a path only because some source reads
/// docstrings back), reach nothing the read-only evaluation sandbox leaves
/// in reach. A host module, a signal named on any receiver, a Git
/// configuration write, any other string that names a path or a command
/// outside the workspace, and an unread module still count.
pub(in crate::pretool) fn python_reaches_host_beyond_library_text(
    source: &str,
    graph: &Graph,
) -> bool {
    let source = super::workspace::localize(source, &graph.workspace);
    let views = code_line_views(Language::Python, &source);
    acts_past_the_workspace(&source, &views.join("\n"))
        || views
            .iter()
            .any(|view| super::names_outside_path(view, false))
        || (graph.docstrings_read && docstring_names_outside_path(&source))
}

/// Like [`python_reaches_host_beyond_library_text`], leaving out as well what
/// names a place only for a reader (`super::places`): a string that is only a
/// symbol (a template lexer's `"~"` operator), an escape a pattern starts with
/// (`r"\\."`), and the docstrings, unless some source names a docstring
/// reader (`__doc__`). Only a caller that has the program judged again by the
/// `python -c` rule may use this.
pub(in crate::pretool) fn python_reaches_host_beyond_library_symbols(
    source: &str,
    graph: &Graph,
) -> bool {
    let source = super::workspace::localize(source, &graph.workspace);
    let views = code_line_views(Language::Python, &source);
    let named = |views: &[String]| {
        views
            .iter()
            .any(|view| names_place(view, graph.docstrings_named))
    };
    acts_past_the_workspace(&source, &views.join("\n"))
        || if graph.docstrings_named {
            named(&docstring_views(&source))
        } else {
            named(&views)
        }
}

/// Whether `source`, whose code without comments is `code`, uses a host
/// module, writes Git configuration or names a signal.
fn acts_past_the_workspace(source: &str, code: &str) -> bool {
    super::reaches_by_module_or_command(code) || names_a_signal(source) || names_a_signal(code)
}

/// The `..` that opens a reStructuredText marker line, with the name it
/// marks: a directive (`.. note::`), a footnote or citation (`.. [1]`), a
/// target (`.. _name:`) or a substitution (`.. |name|`), also right after a
/// docstring's opening quotes. A directive written with one colon
/// (`.. note:`, a common slip that reStructuredText reads as a comment) is
/// the same markup; its name must be a plain word, so a path such as
/// `.. ../x:` is never taken for one. A line may end in `\r\n`. That is
/// markup, not a parent directory; the text after it
/// (`.. [1] ../etc/passwd`) and a path (`../x`, no space after its dots) are
/// kept. A bare `..`, a comment's opening, is kept too: code that reads the
/// docstring back (`__doc__.split()[0]`) gets the parent directory from it.
static RST_MARKER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?m)^([ \t]*(?:[rRuUbB]{0,2}(?:"""|'\x27\x27))?)\.\."#,
        r"[ \t]+(?:[^\s:]+::|[A-Za-z][\w-]*:|\[[^\]\s]*\]|_[^:\n]*:|\|[^|\n]*\|)(?:[ \t]|\r?$)",
    ))
    .unwrap()
});

/// Whether a module that reads docstrings back (`print(__doc__)`) names a
/// path outside the workspace in one. It may use what its docstrings say, so
/// they count in full, as code does, with only each marker left out.
fn docstring_names_outside_path(source: &str) -> bool {
    docstring_views(source)
        .iter()
        .any(|view| super::names_outside_path(view, true))
}

/// The views of `source` with the marker of each reStructuredText line gone.
fn docstring_views(source: &str) -> Vec<String> {
    let unmarked = RST_MARKER.replace_all(source, "$1 ");
    code_line_views(Language::Python, &unmarked)
}

/// `code` without the text of its docstrings, unless some source reads
/// docstrings back. Prose such as "the builtins are supported" or "compile
/// the pattern first" runs nothing; a docstring only becomes code when it is
/// read (`f.__doc__`), and then it is kept.
fn runnable(code: &str, graph: &Graph) -> String {
    if graph.docstrings_read {
        code.to_owned()
    } else {
        super::super::docstrings::without_docstring_text(code)
    }
}

#[cfg(test)]
#[path = "host_reach_computed_tests.rs"]
mod tests;
