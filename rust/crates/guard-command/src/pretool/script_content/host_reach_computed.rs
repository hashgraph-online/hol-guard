//! Programs whose only reach past the workspace is a module imported under
//! a computed name (`import_module(name)`), which the read-only evaluation
//! sandbox contains, or what the text of a library the program imports says
//! (`python_reaches_host_beyond_library_text`).

use std::sync::LazyLock;

use regex::Regex;

use super::super::{code_line_views, Language};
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
    let code = views.join("\n");
    super::reaches_by_module_or_command(&code)
        || names_a_signal(&source)
        || names_a_signal(&code)
        || views
            .iter()
            .any(|view| super::names_outside_path(view, false))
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
