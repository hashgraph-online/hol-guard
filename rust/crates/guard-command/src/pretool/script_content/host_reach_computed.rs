//! Programs whose only reach past the workspace is one the read-only
//! evaluation sandbox contains: a module imported under a computed name
//! (`import_module(name)`), or, in a local module the program imports, a
//! docstring the module reads back.

use std::sync::LazyLock;

use regex::Regex;

use super::super::{code_lines, Language};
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
        || names_a_signal(&code)
        || CODE_FROM_STRING.is_match(&super::super::constant_import::without_constant_imports(
            &code,
            graph.imports_unshadowed,
        ))
}

/// Like [`python_reaches_host_beyond_dynamic_code`] for a local module the
/// program imports, leaving out also the docstrings it reads back: the
/// read-only evaluation sandbox exposes no path past the workspace to read or
/// write, and a library's reStructuredText markup (`.. note::`,
/// `.. [1] http://...`) names `..` that way whenever some module reads
/// `__doc__`. Every other string keeps the screen, shell commands handed to
/// `os.system` among them, as do a host module, a signal, a Git configuration
/// write and code run from a string.
pub(in crate::pretool) fn module_reaches_host_beyond_evaluation(
    source: &str,
    graph: &Graph,
) -> bool {
    let source = super::workspace::localize(source, &graph.workspace);
    let code = code_lines(Language::Python, &source);
    super::HOST_MODULE.is_match(&code)
        || super::super::constant_import::held(&code, |imports| {
            super::HOST_MODULE.is_match(imports)
        })
        || super::signals_processes(&code)
        || super::git_config_list_writes(&code)
        || super::names_outside_path(&code, false)
        || names_a_signal(&source)
        || names_a_signal(&code)
        || CODE_FROM_STRING.is_match(&super::super::constant_import::without_constant_imports(
            &code,
            graph.imports_unshadowed,
        ))
}
