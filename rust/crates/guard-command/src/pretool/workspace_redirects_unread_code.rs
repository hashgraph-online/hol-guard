//! Ways a Python program runs code its imports do not name.
//!
//! After a `cd` the text of the modules a program imports is read from the
//! folder it runs in. What it runs any other way is text no check opened: a
//! file handed to a loader or a test runner, another process, `exec` or an
//! import function held under another name, a module named only in a string.
//! The patterns below look for the names such a program has to use, wherever
//! they stand, so a comment that mentions one costs a review and nothing more.

use std::sync::LazyLock;

use regex::Regex;

/// What runs a file no import names: a source loader, a test runner, a
/// profiler or debugger given code to run, or another process.
static RUNS_AN_UNREAD_FILE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:runpy|imp|pkgutil|zipimport|run_path|run_module|\w*Loader|load_module",
        r"|exec_module|load_source|source_to_code|spec_from_file_location",
        r"|spec_from_loader|__loader__|__spec__|runsource|runcode|importfile",
        r"|InteractiveConsole|InteractiveInterpreter",
        r"|\w*subprocess\w*|multiprocessing|pty|\w*[Pp]open\w*)\b",
        r"|\b(?:system|startfile|\w*spawn\w*|exec(?:l|le|lp|lpe|v|ve|vp|vpe|file))\s*\(",
        // The same function under another name (`run = os.system`).
        r"|\.\s*(?:system|startfile|\w*spawn\w*|exec(?:l|le|lp|lpe|v|ve|vp|vpe|file))\b",
        r"|\b(?:pytest|unittest|timeit|doctest|pydoc|pdb|cProfile)\s*\.\s*\w+\s*\(",
        r"|\bfrom\s+(?:pytest|timeit|doctest|pydoc|pdb|cProfile)\s+import\b",
        r"|\bfrom\s+unittest\s+import\b.*\bmain\b",
    ))
    .unwrap()
});

/// The same functions reached without calling them by name, where no check
/// sees the call: `run = exec`, `getattr(os, "system")`, a lookup in a
/// module's `__dict__`. Also what runs code out of a data, path or settings
/// file, or loads a compiled library.
static RUNS_CODE_UNDER_ANOTHER_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        // `exec` or `eval` as a value: assigned, passed on, listed, returned.
        r"(?:[=(,\[{:\\]|\b(?:return|yield|else|or|and|in|lambda))\s*(?:exec|eval)[ \t]*",
        r"(?:[,)\]};:.#\\\r\n]|$|(?:if|for|or|and|else|as|is|in)\b)",
        r"|\b(?:exec|eval)\s*\.\s*__call__|\b(?:__builtins__|builtins)\b",
        r"|\b(?:system|startfile|\w*spawn\w*|exec\w+)\s+as\b",
        r"|\b(?:getattr|attrgetter|methodcaller)\s*\([^)]*",
        r#"['"](?:exec\w*|eval|system|startfile|\w*spawn\w*)['"]"#,
        r"|(?:\b__dict__|\b(?:vars|globals|locals)\s*\([^)]*\))",
        r"\s*(?:\[|\.\s*(?:get|items|values)\b)",
        r"|\b(?:shelve|marshal|dill|cloudpickle|joblib|Unpickler|ctypes)\b",
        r"|\bpickle\s*\.\s*load\b|\bpickle\s*\.\s*loads\s*\([^\n]*\b(?:open|read\w*)\b",
        r"|\b(?:addsitedir|addpackage|execsitecustomize|fileConfig|run_setup)\b",
        r"|\b(?:profile|bdb|trace)\s*\.\s*(?:run\w*|Trace|Bdb|Profile)\s*\(",
    ))
    .unwrap()
});

/// Functions that import a module named in a string, other than the import
/// functions themselves ([`imports_out_of_sight`]), and types that turn a
/// compiled file into a function.
static LOADS_A_NAMED_MODULE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:entry_points|EntryPoint|dictConfig|DictConfigurator|find_class|resolve_name",
        r"|FunctionType|LambdaType|CodeType)\b",
        // `mock.patch("probe.name")` imports `probe`.
        r#"|\bpatch(?:\s*\.\s*\w+)?\s*\(\s*['"]"#,
        // A function of a system module looked up by a name built on the spot.
        r"|\b(?:getattr|attrgetter|methodcaller)\s*\(\s*(?:os|sys|posix|nt|signal)\b",
        // Letters Python reads as their ASCII form in a name.
        r"|[\u{aa}\u{ba}\u{17f}\u{2b0}-\u{2b8}\u{2e1}-\u{2e3}\u{1d2c}-\u{1d6a}\u{2071}\u{207f}]",
        r"|[\u{2090}-\u{209c}\u{2102}\u{2107}\u{210a}-\u{2113}\u{2115}\u{2119}-\u{211d}\u{2124}]",
        r"|[\u{2128}\u{212a}-\u{2139}\u{2145}-\u{2149}\u{2160}-\u{2188}\u{2c7c}\u{2c7d}]",
        r"|[\u{fb00}-\u{fb06}\u{fe33}\u{fe34}\u{fe4d}-\u{fe4f}\u{ff21}-\u{ff5a}\u{1d400}-\u{1d7ff}]",
    ))
    .unwrap()
});

/// A mention of the import machinery.
static IMPORT_MACHINERY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:importlib|import_module|__import__)\b").unwrap());

/// What may follow `importlib` where the program uses it: a part that loads
/// nothing, or the import function, which is then judged by its own name.
static IMPORTLIB_USED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A\s*\.\s*(?:util|metadata|import_module|reload|invalidate_caches)\b").unwrap()
});

/// What may follow `importlib` in an import statement: nothing, one of those
/// parts, or a list of them under their own names.
static IMPORTLIB_IMPORTED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\A(?:[ \t]*(?:[,;#\r\n]|$)|[ \t]*\.[ \t]*(?:util|metadata)\b",
        r"|[ \t]+import(?:[ \t,]+(?:util|metadata|import_module|reload|invalidate_caches)\b)+",
        r"[ \t]*(?:[;#\r\n]|$))",
    ))
    .unwrap()
});

/// A call of an import function with one constant name, which the scan of the
/// imported modules reads like an `import` statement.
static CONSTANT_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\A\s*\(\s*(?:"[\w.]+"|'[\w.]+')\s*\)"#).unwrap());

/// Whether `program` may run code that no reading of its imports opened.
pub(in crate::pretool) fn may_run(program: &str) -> bool {
    RUNS_AN_UNREAD_FILE.is_match(program)
        || RUNS_CODE_UNDER_ANOTHER_NAME.is_match(program)
        || LOADS_A_NAMED_MODULE.is_match(program)
        || imports_out_of_sight(program)
}

/// Whether `program` names the import machinery in a way that leaves open
/// which module gets loaded: `getattr(importlib, "import_module")`, `load =
/// __import__`, `import importlib as il`, `import_module(name)`. A plain
/// import statement, a call with a constant name and the parts of `importlib`
/// that load nothing are read.
fn imports_out_of_sight(program: &str) -> bool {
    IMPORT_MACHINERY.find_iter(program).any(|found| {
        let after = &program[found.end()..];
        let line_start = program[..found.start()]
            .rfind(['\n', ';'])
            .map_or(0, |at| at + 1);
        let before = program[line_start..found.start()].trim_start();
        let statement = before.starts_with("import ") || before.starts_with("from ");
        match found.as_str() {
            "importlib" if statement => !IMPORTLIB_IMPORTED.is_match(after),
            "importlib" => !IMPORTLIB_USED.is_match(after),
            // The name in `from importlib import import_module`, which the
            // branch above read whole.
            "import_module" if before.starts_with("from importlib import ") => false,
            _ => !CONSTANT_CALL.is_match(after),
        }
    })
}

#[cfg(test)]
#[path = "workspace_redirects_unread_code_tests.rs"]
mod tests;
