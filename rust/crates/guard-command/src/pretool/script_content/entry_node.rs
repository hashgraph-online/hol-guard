//! Whether Node code given in a command does more than compute.
//!
//! Node has no reach screen, so any way from the language to a module, the
//! process or the network keeps the review. Node also offers its own modules
//! as names in such code: `fs.rmSync('a')` works there without a `require`.
//! And whoever can build a member's name can spell any of them unseen
//! (`module['requ' + 'ire']`), so a member is reached by its plain name or by
//! a number.

use regex::Regex;
use std::sync::LazyLock;

/// Names that lead out of the language, wherever they stand.
static WAYS_OUT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(require|import|module|exports|process|eval|Function|global|globalThis|GLOBAL",
        r"|Reflect|Proxy|WebAssembly|prepareStackTrace|setEngine|arguments|_stdout|_stderr",
        r"|getOwnPropertyDescriptors?|definePropert(y|ies)|getPrototypeOf|__proto__|__lookup[GS]etter__",
        r"|fetch|WebSocket|EventSource|XMLHttpRequest|Worker|localStorage|sessionStorage",
        r"|child_process|cluster|dgram|dns|fs|http|http2|https|inspector|net|os|repl|sea",
        r"|sqlite|tls|trace_events|tty|v8|vm|wasi|worker_threads|Deno|Bun)\b",
        // The class of anything leads to the one that compiles code. A class
        // may still have a constructor of its own.
        r"|[.\x22\x27\x60]\s*constructor\b|\bconstructor\s*([^\s(]|$)",
        // The same reached around a comment, or through a scope made of it.
        r"|//[^\n]*\n\s*constructor\b|\bwith\s*(\(|/|$)",
        // Used as a name, `of` hides what a bracket after it picks from.
        r"|\bof\s*([=,)}\](:{;/]|of\b|extends\b)",
        // Outside a class this is every global name at once.
        r"|\bthis\s*([^\s.]|$)",
        // A letter written as its number, or a comment inside an expression.
        r"|\\[ux0-9]|/\*",
        // A computed name in a pattern, a class or an object.
        r"|[{,;}]\s*\[[^\]]*\]\s*[:(=]",
    ))
    .expect("static pattern")
});

/// Words a list may follow. After anything else a bracket picks a member.
const BEFORE_A_LIST: [&str; 7] = ["return", "of", "in", "case", "typeof", "else", "void"];

/// Objects that hold more than a program needs, and the members it may use.
/// Handed on whole, their values can be walked without naming one.
const WIDE_OBJECTS: [(&str, &[&str]); 2] = [
    (
        "Object",
        &[
            "assign",
            "entries",
            "freeze",
            "fromEntries",
            "keys",
            "values",
        ],
    ),
    (
        "console",
        &["debug", "dir", "error", "info", "log", "table", "warn"],
    ),
];

pub(super) fn does_more_than_compute(program: &str) -> bool {
    WAYS_OUT.is_match(program)
        || WIDE_OBJECTS
            .iter()
            .any(|(object, members)| uses_more_of(program, object, members))
        || program
            .match_indices('[')
            .any(|(at, _)| picks_a_member(&program[..at]) && !a_number_closes(&program[at + 1..]))
}

/// Whether `object` stands anywhere but before a plain call of one of
/// `members`.
fn uses_more_of(program: &str, object: &str, members: &[&str]) -> bool {
    let part_of_a_name = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    program.match_indices(object).any(|(at, _)| {
        let after = &program[at + object.len()..];
        let own_name =
            !program[..at].ends_with(part_of_a_name) && !after.starts_with(part_of_a_name);
        own_name
            && !after.strip_prefix('.').is_some_and(|rest| {
                members.iter().any(|member| {
                    rest.strip_prefix(member)
                        .is_some_and(|rest| rest.trim_start().starts_with('('))
                })
            })
    })
}

fn picks_a_member(before: &str) -> bool {
    let text = before.trim_end();
    // A comment may end in anything.
    let line = text.rsplit('\n').next().unwrap_or(text);
    if line.contains("//") {
        return true;
    }
    let before = text;
    // A spread list, or a set of letters at the start of a pattern. An escaped
    // bracket there may end the pattern instead.
    if before.ends_with("...") || (before.ends_with("(/") && !before.ends_with("\\(/")) {
        return false;
    }
    let name = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    if !before.ends_with(name) {
        return before.ends_with([')', ']', '}', '"', '\'', '`', '.', '/']);
    }
    let rest = before.trim_end_matches(name);
    let word = &before[rest.len()..];
    rest.trim_end().ends_with('.') || !BEFORE_A_LIST.contains(&word)
}

/// Whether `after`, the text behind a bracket, is a plain number up to its end.
fn a_number_closes(after: &str) -> bool {
    after.split_once(']').is_some_and(|(index, _)| {
        !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit())
    })
}

#[cfg(test)]
mod tests {
    use super::does_more_than_compute;

    #[test]
    fn plain_computing_is_left_alone() {
        for program in [
            "console.log(1 + 1)",
            "console.log (1 + 1)",
            "console.log\n(Object.keys ({ a: 1 }))",
            "class A { constructor() { this.x = 1 } } console.log(new A().x)",
            "const words = ['a', 'b']; console.log(words.length, words[0])",
            "console.log(Math.max(...[1, 2]), JSON.stringify({ a: [1, 2] }))",
            "const f = () => { return [1, 2] }; for (const n of [3, 4]) console.log(n)",
            "console.log(new Date(0).toISOString(), 'a-b'.split('-').join('+'))",
            "console.log('done with a list'.replace(/[aeiou]/g, '-'))",
            "console.log(Object.keys({ a: 1 }), Object.entries({ b: 2 })[0])",
            "class ObjectList {} console.log(new ObjectList())",
        ] {
            assert!(!does_more_than_compute(program), "{program}");
        }
    }

    #[test]
    fn every_way_out_of_the_language_is_found() {
        for program in [
            "require('fs').rmSync('a')",
            "fs.rmSync('a')",
            "this.fs.rmSync('a')",
            "child_process.execSync('make')",
            "module['requ' + 'ire']('fs').unlinkSync('a')",
            "this['proc' + 'ess'].exit()",
            "Object.values(this)",
            "const g = this\nconsole.log(g)",
            "[]['fil' + 'ter']['const' + 'ructor']('return 1')()",
            "const k = ['const', 'ructor'].join(''); const f = [].at; f[k]('return 1')()",
            "const { constructor: C } = () => {}; C('return 1')()",
            "const k = 'const' + 'ructor'; const { [k]: C } = () => {}; C('return 1')()",
            "(() => {}).constructor('return 1')()",
            "(() => {})/**/['const' + 'ructor']('return 1')()",
            "Object.getOwnPropertyDescriptor(Array.prototype, 'const' + 'ructor')",
            "\\u0072equire('fs')",
            "Array.of['const' + 'ructor']('return 1')()",
            "fetch('https://example.com')",
            "const k = 'const' + 'ructor'; Object.defineProperty({}, k, { enumerable: true })",
            "Object['define' + 'Property']({}, 'a', {})",
            "Object.defineProperty ({}, 'a', {})",
            "console.log.bind (console)",
            "console.log(Object.values(Object)[0])",
            "const o = Object; o.values(o)",
            "Object.values(console).at(0)",
            "const f = [].at\nf // return\n['const' + 'ructor']('return 1')()",
            "const f = [].at; const of = f; of['const' + 'ructor']('return 1')()",
            "const f = [].at; const g = f. // a\nconstructor('return 1')",
            "/\\(/['const' + 'ructor']",
            "/a=/['const' + 'ructor']",
            "with ([].at) { constructor('return 1')() }",
        ] {
            assert!(does_more_than_compute(program), "{program}");
        }
    }
}
