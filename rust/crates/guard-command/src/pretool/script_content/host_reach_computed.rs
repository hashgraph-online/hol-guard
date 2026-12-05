//! Programs whose only reach past the workspace is a module imported under
//! a computed name (`import_module(name)`), which the read-only evaluation
//! sandbox contains.

use std::sync::LazyLock;

use regex::Regex;

use super::super::{code_lines, Language};
use super::signals::names_a_signal;
use super::Graph;

/// The dynamic-code pattern without `import_module`: code run from a string, which
/// may do anything at all.
static CODE_FROM_STRING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?m)(?:^|[^.\w]|\b(?:builtins|__builtins__)\s*\.\s*)",
        r"(?:eval|exec|__import__|compile)\s*\(",
    ))
    .unwrap()
});

/// Like [`super::python_reaches_host`], leaving out only modules imported under a
/// computed name (`import_module(name)`): what remains is a host module, a
/// signal, a git config write, a path outside the workspace, or code run from
/// a string (`eval`, `exec`, `__import__`, `compile`). Because a computed
/// import may hand back `os` under any name, a signal method named on any
/// receiver also remains.
pub(in crate::pretool) fn python_reaches_host_beyond_dynamic_code(
    source: &str,
    graph: &Graph,
) -> bool {
    let source = super::workspace::localize(source, &graph.workspace);
    let code = code_lines(Language::Python, &source);
    super::reaches_beyond_dynamic_code(&code, graph)
        || names_a_signal(&source)
        || CODE_FROM_STRING.is_match(&super::super::constant_import::without_constant_imports(
            &code,
            graph.imports_unshadowed,
        ))
}
