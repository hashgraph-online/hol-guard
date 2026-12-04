//! `urllib.parse` and `urllib.error` only parse strings and define
//! exceptions; they open no connection. Their names, as a module path or as
//! `from urllib import parse`, are set aside so the `urllib` client name no
//! longer reads as network use.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

static PURE_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\burllib\.(parse|error)\b").unwrap());

/// `from urllib import parse, error as e`, also in parentheses across lines,
/// at the start of a line or after `;` or the `:` of an inline block.
static PURE_FROM: LazyLock<Regex> = LazyLock::new(|| {
    let name = r"(?:parse|error)(?:[ \t]+as[ \t]+\w+)?";
    Regex::new(&format!(
        r"(?m)((?:^|[;:])[ \t]*from[ \t]+)urllib([ \t]+import[ \t]+(?:{name}(?:[ \t]*,[ \t]*{name})*|\(\s*{name}(?:\s*,\s*{name})*\s*,?\s*\))[ \t]*(?:$|;|#))"
    ))
    .unwrap()
});

static URLLIB: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\burllib\b").unwrap());

/// Ways to reach a module without naming it in an import: `__import__` of
/// `urllib.parse` returns the `urllib` package itself, and a module table or
/// namespace lookup can fetch `urllib.request` once another module loaded it,
/// and `runpy` or `pkgutil.resolve_name` run or return a module named by a
/// computed string. Any builtin function's `__self__` is the `builtins`
/// module, so that name counts too, as do the other ways to fetch an
/// attribute by a computed name (`__getattribute__`, `attrgetter`,
/// `getmembers`) or walk to another object's namespace.
static DYNAMIC_REACH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:__import__|import_module|importlib|runpy|pkgutil|resolve_name|getattr|__getattribute__|__getattr__|attrgetter|methodcaller|getmembers|getmodule|__globals__|__subclasses__|__mro__|__bases__|__base__|__loader__|__spec__|globals|locals|vars|modules|__dict__|__self__|__builtins__|builtins|eval|exec|compile)\b").unwrap()
});

/// `re.compile` builds a pattern, not code, so it alone is set aside before
/// the builtin `compile` is looked for. Any other dotted `compile` still
/// counts: `print.__self__.compile` is the builtin.
static RE_COMPILE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(^|[^\w.])re\.compile\b").unwrap());

fn reaches_dynamically(code: &str) -> bool {
    DYNAMIC_REACH.is_match(&RE_COMPILE.replace_all(code, "${1}re.pattern"))
}

const MAX_PASSES: usize = 8;

/// `code` with its uses of the parse-only parts of `urllib` renamed, or
/// `code` itself when any other mention of `urllib` remains or the script
/// looks modules up dynamically. Another module may load `urllib.request`
/// (`xml.sax.saxutils` does), and a script that then reaches the `urllib`
/// package gets the network without importing it.
pub(super) fn set_aside(code: &str) -> Cow<'_, str> {
    if !URLLIB.is_match(code) || reaches_dynamically(code) {
        return code.into();
    }
    let mut renamed = code.to_owned();
    // A terminating `;` belongs to one match, so a second import after it on
    // the same line is renamed by the next pass.
    for _ in 0..MAX_PASSES {
        let next = PURE_FROM.replace_all(&renamed, "${1}urllib_pure${2}");
        if next == renamed {
            break;
        }
        renamed = next.into_owned();
    }
    let renamed = PURE_PATH.replace_all(&renamed, "urllib_$1");
    if URLLIB.is_match(&renamed) {
        return code.into();
    }
    renamed.into_owned().into()
}

#[cfg(test)]
#[path = "pure_urllib_tests.rs"]
mod tests;
