//! What a program writes, where other programs of the command are read.
//!
//! A module is read when the command is judged. A program that then writes over
//! it, as `fs.copyFileSync('open.js', 'helper.js')`, would have another run in
//! its place. So where a program loads files of the project, each write has to
//! name a data file in plain sight.

use std::sync::LazyLock;

use regex::Regex;

use super::{code_lines, Language};

static FILES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bfs\b").unwrap());
static LOADED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\brequire\s*\(\s*["'](?:node:)?fs(?:/promises)?["']\s*\)"#).unwrap()
});
/// The names a program may give the module, so that each use is seen.
const HANDLE: &str = "(?:fs|fsp|fsSync|fsPromises|promises)";
static HANDLES: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!(r"\b{HANDLE}\b")).unwrap());
/// The module taken in under such a name, or as a list of its calls. A
/// `require` of it is written as `fs` by then. It may stand further along one
/// declaration, as in `const http = require("http"), fs = require("fs")`.
static TAKES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?:\b(?:const|let|var)\s+|,\s*)(?:{HANDLE}|\{{([\w\s,:]*)\}})\s*=\s*fs(?:\s*\.\s*promises)?\s*(?:(,)|[;\n]|$)|\bimport\s*(?:\*\s*as\s+)?(?:{HANDLE}\s|\{{([\w\s,]*)\}})\s*from\s*["'](?:node:)?fs(?:/promises)?["']"#
    ))
    .unwrap()
});
/// The start of a declaration up to the comma before its next name. Only plain
/// values may stand before that comma: in `copy(0, fs = require("fs"))` the
/// module goes on to the call as well.
static DECLARES: LazyLock<Regex> = LazyLock::new(|| {
    let name = r"(?:[\w$]+|\{[\w\s,:]*\})";
    let value = r#"(?:require\s*\(\s*["'][\w:@./-]+["']\s*\)|[\w$]+)(?:\s*\.\s*\w+)*"#;
    let one = format!(r"{name}(?:\s*=\s*{value})?\s*");
    Regex::new(&format!(r"\b(?:const|let|var)\s+{one}(?:,\s*{one})*$")).unwrap()
});
/// More than any program needs. Each is looked for from the start of the text.
const MAX_TAKEN: usize = 32;
/// One entry of the list. Only the inner module may be given another name.
static ENTRY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"^(?:promises(?:\s*:\s*|\s+as\s+){HANDLE}|\w+)$")).unwrap()
});
/// A use of the module: one of its members, by name.
static MEMBER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\??\.\s*([A-Za-z]\w*)(?:[^\w\\]|$)").unwrap());
static OF_HANDLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"\b{HANDLE}\s*\??\.\s*$")).unwrap());
/// The calls that write, remove or replace a file.
static WRITES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:(?:writeFile|appendFile|copyFile|cp|rename|link|symlink|unlink|rm|open)(?:Sync)?|(?:create)?WriteStream)\b",
    )
    .unwrap()
});
/// Those whose first argument is the only file they change.
static CHANGES_FIRST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:(?:writeFile|appendFile|unlink|rm|open)(?:Sync)?|createWriteStream)$").unwrap()
});
static CALLED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(?:\?\.\s*)?\(").unwrap());
/// A program's own `join` could return any name.
static OWN_JOIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bfunction\s+(?:join|resolve)\b|\b(?:join|resolve)\s*=[^=]").unwrap()
});
/// Endings of files that Node does not run when a module names them. JSON is
/// read as data.
const DATA: &str =
    "log|txt|json|jsonl|ndjson|md|csv|tsv|html|htm|css|svg|xml|db|sqlite|sqlite3|pid|lock";
/// A data file written out, alone or as the last part of a joined path.
static DATA_FILE: LazyLock<Regex> = LazyLock::new(|| {
    let name = |quote: &str| format!(r"{quote}(?:[^{quote}\\\n]*/)?[\w.-]+\.(?:{DATA}){quote}");
    Regex::new(&format!(
        r#"^\s*(?:(?:path\s*\.\s*)?(?:join|resolve)\s*\((?:[^()?|]|process\.cwd\(\))*,\s*(?:{0}|{1}|{2})\s*\)|(?:{0}|{1}|{2}))\s*$"#,
        name("\""),
        name("'"),
        name("`"),
    ))
    .unwrap()
});
/// Settings that choose which file a module name leads to.
static CHOOSES_MODULE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:package|[jt]sconfig[\w.-]*)\.json").unwrap());
static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*([A-Za-z_]\w*)\s*$").unwrap());
/// A module of the project that Node runs although its name ends like data.
static DATA_ENDING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"(?i)\.(?:{DATA})$")).unwrap());

/// Whether `file` is run as code although its name says it holds data.
pub(super) fn runs_data(file: &str) -> bool {
    DATA_ENDING.is_match(file) && !file.to_ascii_lowercase().ends_with(".json")
}

/// Whether a program made of `sources` may write a file that Node runs.
pub(in crate::pretool::script_content) fn may_write_code(sources: &[String]) -> bool {
    sources.iter().any(|source| {
        let code = code_lines(Language::Node, source);
        FILES.is_match(&code) && !writes_only_data(&LOADED.replace_all(&code, "fs"))
    })
}

fn writes_only_data(code: &str) -> bool {
    let mut code = code.to_owned();
    let mut listed = Vec::new();
    for taken in 0.. {
        let Some(found) = TAKES.captures(&code) else {
            break;
        };
        if taken == MAX_TAKEN {
            return false;
        }
        let range = found.get(0).map(|found| found.range()).unwrap_or_default();
        if code[range.start..].starts_with(',') && !DECLARES.is_match(&code[..range.start]) {
            return false;
        }
        let list = found
            .get(1)
            .or(found.get(3))
            .map_or("", |list| list.as_str());
        for entry in list.split(',').map(str::trim) {
            if !entry.is_empty() && !ENTRY.is_match(entry) {
                return false;
            }
            listed.push(entry.to_owned());
        }
        // Two in a row share the comma between them, so it stays for the next,
        // behind the start of the declaration.
        let kept = match (found.get(2), code[range.start..].starts_with(',')) {
            (Some(_), true) => "\n,",
            (Some(_), false) => "\nlet _,",
            _ => "\n",
        };
        code.replace_range(range, kept);
    }
    HANDLES.find_iter(&code).all(|used| {
        MEMBER
            .captures(&code[used.end()..])
            .is_some_and(|member| !matches!(&member[1], "default" | "valueOf"))
    }) && WRITES.find_iter(&code).all(|name| {
        let before = code[..name.start()].trim_end();
        let own = OF_HANDLE.is_match(before)
            || (listed.iter().any(|entry| entry == name.as_str()) && !before.ends_with('.'));
        if !own {
            return true;
        }
        let rest = &code[name.end()..];
        CHANGES_FIRST.is_match(name.as_str())
            && CALLED
                .find(rest)
                .and_then(|call| first_argument(&rest[call.end()..]))
                .is_some_and(|file| names_data(&code, file))
    })
}

/// The text up to the comma or bracket that ends the first argument.
fn first_argument(text: &str) -> Option<&str> {
    let (mut quote, mut depth, mut escaped) = (None, 0_usize, false);
    for (at, current) in text.char_indices() {
        if std::mem::take(&mut escaped) {
            continue;
        }
        match (quote, current) {
            (_, '\\') => escaped = true,
            (Some(open), _) if open == current => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'' | '`') => quote = Some(current),
            (None, '(' | '[' | '{') => depth += 1,
            (None, ',' | ')') if depth == 0 => return Some(&text[..at]),
            (None, ')' | ']' | '}') => depth = depth.checked_sub(1)?,
            _ => {}
        }
    }
    None
}

fn names_data(code: &str, file: &str) -> bool {
    if OWN_JOIN.is_match(code) {
        return false;
    }
    if DATA_FILE.is_match(file) {
        return !CHOOSES_MODULE.is_match(file);
    }
    NAME.captures(file)
        .is_some_and(|found| always_data(code, &found[1]))
}

/// Whether `name` is one constant that holds a data file, and is used only
/// as the first argument of a call. A parameter of the same name would
/// hold something else.
fn always_data(code: &str, name: &str) -> bool {
    let Ok(uses) = Regex::new(&format!(r"\b{name}\b")) else {
        return false;
    };
    let mut declared = 0;
    let used = uses.find_iter(code).all(|found| {
        let before = code[..found.start()].trim_end();
        let after = &code[found.end()..];
        if let Some(value) = before
            .ends_with("const")
            .then(|| after.trim_start().strip_prefix('='))
            .flatten()
        {
            declared += 1;
            let end = value.find([';', '\n']).unwrap_or(value.len());
            let value = &value[..end];
            return DATA_FILE.is_match(value) && !CHOOSES_MODULE.is_match(value);
        }
        USED_IN_CALL.is_match(before) && !DEFINES.is_match(before) && !OPENS_BODY.is_match(after)
    });
    used && declared == 1
}

/// The start of a call that takes a file first.
static USED_IN_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:(?:exists|readFile|writeFile|appendFile|stat|unlink|rm|access|open)(?:Sync)?|create(?:Read|Write)Stream|dirname|basename)\s*\($",
    )
    .unwrap()
});
static DEFINES: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bfunction\s*\*?\s*\w+\s*\($").unwrap());
/// The end of a method's parameters, as in `open(file) {`.
static OPENS_BODY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*\)\s*\{").unwrap());
