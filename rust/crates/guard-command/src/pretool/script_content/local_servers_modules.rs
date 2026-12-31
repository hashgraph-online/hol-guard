//! The modules a program beside or at a server loads.
//!
//! A module of the project is read like the program itself, so each has to be
//! named in a way the reader follows. Installed packages are not read: under
//! Node the start-up code holds the servers they start, and under Bun or Deno,
//! which do not run it, only built-in modules are accepted.

use std::path::PathBuf;
use std::sync::LazyLock;

use regex::Regex;

use super::super::{loopback, NODE_RELATIVE};
use super::{
    child_process, code_lines, launched_program, program, read_graph, sources_stay, unmoved,
    writes, Entry, Language, PathContext, Program, COMPUTED_MEMBER,
};

/// A load of a module. A comment before the name hides it from the reader.
static LOADS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\brequire\b|\bimport\s*\(|\b(?:from|import)\s*(?:["'`]|/\*)"#).unwrap()
});
/// The forms in which the name is written out.
static WRITTEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?:(?:require|import)\s*\(\s*(?:"([^"'`\\\n]*)"|'([^"'`\\\n]*)')\s*[),]|(?:from|import)\s*(?:"([^"'`\\\n]*)"|'([^"'`\\\n]*)')|require\s*\.\s*(?:main|resolve)\b|require[ \t]+(?P<word>\w+))"#,
    )
    .unwrap()
});
/// A file beside the program, a built-in module or an installed package. A
/// full path, a `file:` address, `..` alone and a name from the `imports` of
/// `package.json` also lead to a file of the project, which would go unread.
static FOLLOWED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\.{1,2}/[^%?#]+|node:[a-z_0-9/]+|bun:test|[@A-Za-z0-9][\w@./+-]*)$").unwrap()
});
static BUILT_IN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:\.{1,2}/.+|node:.+|bun:test|(?:assert|buffer|child_process|crypto|events|fs|http|http2|https|net|os|path|perf_hooks|querystring|readline|stream|string_decoder|timers|tls|tty|url|util|zlib)(?:/[a-z]+)?)$",
    )
    .unwrap()
});

/// Ways a program changes what a load runs, or runs text it was handed: the
/// loader's own parts, a module object handed on or asked for its constructor
/// or its search path, the `require` among the `arguments` of a module, and
/// `eval` or `Function` under any name. The file read is then not what runs.
static REPLACES_LOADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?x)
        \b_(?:extensions|compile|resolveFilename|resolveLookupPaths
            |findPath|initPaths|nodeModulePaths|preloadModules)\b
        | \bregisterHooks\b
        | \bmodule\s*(?:\?\.\s*)?\[
        | \bmodule\s*\??\.\s*paths\b
        | (?:^|[^=!]=|=>|[(,:?\[{]|&&|\|\||\breturn\b)\s*module\s*(?:[;,)\]}\r\n]|\bas\b|$)
        | (?:\.|\[\s*["'`])\s*constructor\b
        | [{,]\s*["']?constructor["']?\s*[:,}]
        | \barguments\s*\[ | (?:=|\.\.\.|[(,])\s*arguments\b
        | \beval\s*[(;,)\].?] | [=:]\s*eval\b
        | \bFunction\s*[(;,)\].?\[] | =\s*Function\b
        | \.\s*\w*\\u(?:00|\{0*)[4-7]
        | \[\s*["'`][^"'`\]\n]*\\(?:x|u00|u\{0*|1)[4-7]
        "#,
    )
    .unwrap()
});
/// `process` or the global object asked for a member whose name is worked out,
/// or handed on under another name, so that a member that replaces code, as
/// `getBuiltinModule`, is reached without being named.
static HANDS_ON_PROCESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?x)
        \b(?:process|globalThis|global)\s*(?:\?\.\s*)?\[
        | (?:[^=!]=|=>|[(,:?\[{]|&&|\|\||\breturn\b|\.\.\.)\s*(?:globalThis\s*\.\s*|global\s*\.\s*)?
          (?:process|globalThis|global)\s*(?:[;,)\]}\r\n]|\|\||\?\?|$)
        | \bimport\s+(?:\*\s*as\s+\w+|[A-Za-z_$][\w$]*|\{[^}]*\bdefault\b[^}]*\})\s*from\s*["'](?:node:)?process["']
        | \b(?:require|import)\s*\(\s*["'](?:node:)?process["']\s*\)
        | ["'`]\s*\.\s*concat\s*\(
        | ["'`]\s*,?\s*\]\s*\.\s*join\s*\(\s*(?:""|''|``)\s*\)
        "#,
    )
    .unwrap()
});
/// TypeScript's `globalThis as any`, which an ordinary program writes to keep
/// one value of its own. Beside a member whose name is worked out, or a lookup
/// that takes the name as an argument, it may reach any other.
static RETYPED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:process|globalThis|global)\s+(?:as|satisfies)\b").unwrap());
static LOOKS_UP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bReflect\b|\bObject\s*\.\s*(?:values|entries|assign|create|getOwn\w+)\b").unwrap()
});

/// `process` taken from an object that is not called global. In a function that
/// is not strict, `this` is the global object, and it may have been handed on.
/// A method of that name, as `queue.process(job)`, is not meant.
static PROCESS_OF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\b(?P<holder>[\w$]+)\s*)?\.\s*process\b\s*(?P<called>\()?").unwrap()
});
static TAKES_PROCESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?x)
        \{[^{}]*\bprocess["']?\s*:[^{}]*\}\s*(?:=[^=]|\))
        | [\[,]\s*["'`]process["'`]\s*[\]),]
        | \bwith\s*\(\s*this\b
        | \b(?:Reflect\s*\.\s*\w+|Object\s*\.\s*(?:values|entries|getOwn\w+))\s*\(\s*this\b
        "#,
    )
    .unwrap()
});
/// `this` handed on, or asked for a member whose name is worked out. Outside a
/// class it may be the global object, so beside such names it reaches any
/// member of it, however the name was put together.
static HANDS_ON_THIS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?x)
        (?:[=>(,:?\[{]|&&|\|\||\.\.\.|\b(?:return|yield|await|throw|of|in|case|default)\b)\s*this\s*
          (?:[;,)\]}\r\n]|\|\||\?\?|&&|(?:as|satisfies)\b|$)
        | \bthis\s*(?:\?\.\s*)?\[\s*(?:[^\s\d\]"']|["'][^"'\]]*["']\s*[^\s\]])
        "#,
    )
    .unwrap()
});
/// `function () { … }.bind(this)` gives it to code that is read here as well.
static BINDS_THIS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\}\s*\.\s*bind\s*\(\s*this\s*\)").unwrap());
static LISTS_MEMBERS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bReflect\b|\bObject\s*\.\s*(?:values|entries|getOwn\w+)\b").unwrap()
});
/// A comment put where it would part one of these words from what is done with
/// it, as in `process/**/[name]`.
static PARTED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)
        \b(?:process|globalThis|global|this|module|require)\s*(?:\?\.\s*)?/[*/]
        | (?:\*/|//[^\n]*\n)\s*(?:process|globalThis|global|this|module|require)\s*(?:[;,)\]}\[]|\?\.\s*\[)
        | [\w$)\]]\s*(?:\?\.|\.)\s*/[*/]
        ",
    )
    .unwrap()
});
/// A text that is not written out. Used as the name of a member it may be any.
static DECODES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\bfromCharCode\b|\bfromCodePoint\b|\batob\b|\bunescape\b|\bfrom\s*\([^)]*["'`](?i:hex|base64|base64url|binary|latin1|ascii|ucs-?2|utf-?16le)["'`]|\breverse\s*\(\s*\)\s*\.\s*join\b|\bjoin\s*\(\s*String\b"#,
    )
    .unwrap()
});

/// Whether the program names each member it asks of `process` and of the
/// global object.
fn names_process_members(code: &str) -> bool {
    // The usual import keeps the name, so it hands nothing on.
    let code = USUAL_IMPORT.replace_all(code, "");
    let of_the_global = |found: regex::Captures<'_>| {
        found.name("called").is_some()
            || found
                .name("holder")
                .is_some_and(|holder| matches!(holder.as_str(), "globalThis" | "global"))
    };
    let hands_on_this = || {
        HANDS_ON_THIS.is_match(&BINDS_THIS.replace_all(&code, "}"))
            && (LISTS_MEMBERS.is_match(&code) || COMPUTED_MEMBER.is_match(&code))
    };
    let looks_up = || LOOKS_UP.is_match(&code) || COMPUTED_MEMBER.is_match(&code);
    !HANDS_ON_PROCESS.is_match(&code)
        && PROCESS_OF.captures_iter(&code).all(of_the_global)
        && !TAKES_PROCESS.is_match(&code)
        && !PARTED.is_match(&code)
        && !hands_on_this()
        && !((RETYPED.is_match(&code) || DECODES.is_match(&code)) && looks_up())
}
static USUAL_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\bimport\s+process\s+from\s*["'](?:node:)?process["']|\bprocess\s*=\s*require\s*\(\s*["'](?:node:)?process["']\s*\)"#,
    )
    .unwrap()
});
/// The module that holds the loader.
const LOADER: &[&str] = &["module", "node:module"];

/// The name each load gives, `None` where it gives none that can be read. A
/// mention that loads nothing is left out.
fn names(code: &str) -> impl Iterator<Item = Option<&str>> {
    LOADS.find_iter(code).filter_map(|load| {
        let Some(found) = WRITTEN.captures(&code[load.start()..]) else {
            return Some(None);
        };
        if let Some(name) = (1..=4).find_map(|group| found.get(group)) {
            return Some(Some(name.as_str()));
        }
        // In a sentence a word follows. TypeScript's `require as any` is the
        // function itself, which may then be called with any name.
        found
            .name("word")
            .is_some_and(|word| matches!(word.as_str(), "as" | "satisfies"))
            .then_some(None)
    })
}

/// Whether every module the program loads is named in plain text, in a form
/// whose file is read, and the loader runs that file as it stands.
pub(super) fn named(code: &str) -> bool {
    !REPLACES_LOADER.is_match(code)
        && names_process_members(code)
        && names(code).all(|name| {
            name.is_some_and(|name| {
                FOLLOWED.is_match(name) && !LOADER.contains(&name) && !writes::runs_data(name)
            })
        })
}

/// Whether the program loads no installed package.
pub(super) fn all_built_in(code: &str) -> bool {
    names(code).all(|name| name.is_some_and(|name| BUILT_IN.is_match(name)))
}

/// Whether the program given in the text of the segment at `at` and the
/// project modules it loads are all read, and start no server that leaves this
/// machine. True for a segment that runs no such program.
pub(super) fn inline_stays(
    segments: &[crate::CommandSegmentV1],
    at: usize,
    context: PathContext<'_>,
) -> bool {
    let Some(segment) = segments.get(at) else {
        return false;
    };
    let Some((Language::Node, Program::Inline(source), false)) = launched_program(segment) else {
        return true;
    };
    let folder = unmoved(segments, at, context);
    let entry = Entry::Text {
        source: source.to_owned(),
        directory: folder.and_then(|folder| folder.cwd).map(PathBuf::from),
    };
    read_graph(Language::Node, entry).is_some_and(|(sources, complete)| {
        complete && sources_stay(program(segment), &sources, folder)
    })
}

/// Whether the files read for the segment at `at` are still the ones it runs:
/// no other step, as `cp open.js helper.js`, may have replaced one, nor the
/// program at the launch, whose text and modules are `sources`.
pub(super) fn unchanged(
    segments: &[crate::CommandSegmentV1],
    at: usize,
    launch: usize,
    sources: &[String],
) -> bool {
    let segment = &segments[at];
    // Read as `sources_stay` reads it: a comment inside the call hides nothing,
    // and a call that stands in a comment starts nothing.
    let starts = |source: &str| child_process::starts_script(&code_lines(Language::Node, source));
    let reads = match launched_program(segment) {
        Some((Language::Node, Program::Script(_), false)) => {
            // The program at the launch is bound to its text, but a script it
            // starts is not.
            at != launch || sources.iter().any(|source| starts(source))
        }
        Some((Language::Node, Program::Inline(source), false)) => {
            NODE_RELATIVE.is_match(source) || starts(source)
        }
        Some((Language::Node, Program::Stdin, false)) => {
            segment.arguments.iter().any(|word| word == "--test")
        }
        _ => false,
    };
    if !reads {
        return true;
    }
    let as_data = matches!(
        launched_program(segment),
        Some((_, Program::Script(script), _)) if writes::runs_data(script)
    );
    if as_data || (at != launch && writes::may_write_code(sources)) {
        return false;
    }
    let others: Vec<_> = segments
        .iter()
        .enumerate()
        .filter(|(other, _)| *other != at && *other != launch)
        .map(|(_, segment)| segment.clone())
        .collect();
    // No place is left out: `at` and the launch are already gone.
    !loopback::may_rewrite(&others, others.len())
}
