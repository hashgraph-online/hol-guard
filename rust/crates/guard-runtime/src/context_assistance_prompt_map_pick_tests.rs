//! A prompt whose words are placed nowhere maps by the outline of the one
//! source file named for one of them.
use super::super::project_tests::{project, prompt_map, ON};

const ROUTE: &str =
    "package mux\n\n// Route stores information to match a request.\ntype Route struct {\n\
\tname string\n\tregexp routeRegexpGroup\n}\n\nfunc (r *Route) Name(name string) *Route {\n\
\tr.name = name\n\treturn r\n}\n\nfunc (r *Route) GetName() string {\n\treturn r.name\n}\n";

/// Ten more files that say `route`, so the word places nothing.
fn routing_files() -> Vec<(String, String)> {
    (0..10)
        .map(|at| {
            let text = format!(
                "package mux\n\nfunc helper{at}(r *Route) *Route {{\n\treturn r // route\n}}\n"
            );
            (format!("part{at}.go"), text)
        })
        .collect()
}

fn map_of(extra: &[(&str, &str)], prompt: &str) -> String {
    let files = routing_files();
    let mut list: Vec<(&str, &str)> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    list.extend_from_slice(extra);
    let (home, _project, root) = project(ON, &list);
    prompt_map(home.path(), &root, prompt).unwrap_or_default()
}

#[test]
fn a_common_word_naming_one_source_file_maps_its_outline() {
    let prompt = "Feature route metadata\n\nAdded metadata to route, as proposed in the issue.";
    let text = map_of(
        &[("route.go", ROUTE), ("route_test.go", "package mux\n")],
        prompt,
    );
    assert!(text.contains("route.go:4-7 type Route struct {"), "{text}");
    assert!(
        text.contains("route.go:14-16 func (r *Route) GetName() string {"),
        "{text}"
    );
    // Two files named for the word: neither is the one the prompt means.
    let both = map_of(&[("route.go", ROUTE), ("v2/route.go", ROUTE)], prompt);
    assert!(!both.contains("type Route struct"), "{both}");
    // Only the last extension is dropped: `route.pb.go` is not `route.go`.
    let generated = map_of(&[("route.go", ROUTE), ("route.pb.go", ROUTE)], prompt);
    assert!(
        generated.contains("route.go:4-7 type Route struct {"),
        "{generated}"
    );
    // A generic file name is no subject: `main` names nothing.
    let main = map_of(
        &[("main.go", ROUTE)],
        "Feature main metadata for the route.",
    );
    assert!(!main.contains("type Route struct"), "{main}");
}

/// The short type the outlined file is named for, `Route` in `route.go`, is
/// what such a request changes: it comes whole, fields and all, while its
/// methods stay one line each.
#[test]
fn the_short_type_an_outlined_file_is_named_for_is_shown_whole() {
    let prompt = "Feature route metadata\n\nAdded metadata to route, as proposed in the issue.";
    let text = map_of(&[("route.go", ROUTE)], prompt);
    assert!(text.contains("\tregexp routeRegexpGroup\n}\n```"), "{text}");
    assert!(!text.contains("\treturn r.name"), "{text}");
}

/// A Go method is named after its receiver, so a prompt naming it maps to it.
#[test]
fn a_go_method_is_named_past_its_receiver() {
    use super::super::super::sections::written_name;
    assert_eq!(
        written_name("func (r *Route) GetName() string {").as_deref(),
        Some("GetName")
    );
    assert_eq!(
        written_name("func (Route) Kind() int {").as_deref(),
        Some("Kind")
    );
    assert_eq!(
        written_name("func (l *List[T]) Push(v T) {").as_deref(),
        Some("Push")
    );
    assert_eq!(written_name("func New() *Router {").as_deref(), Some("New"));
    let text = map_of(
        &[("route.go", ROUTE)],
        "Make `GetName` return the empty name for a route built without one.",
    );
    assert!(
        text.contains("route.go:14-16 func (r *Route) GetName() string {"),
        "{text}"
    );
}

/// A common word no file is named for still places nothing.
#[test]
fn a_common_word_no_file_is_named_for_places_nothing() {
    use super::super::tests::{files, later, looking_for};
    use super::super::{map, Asked, MAX_PLAIN_FILES};
    let uses = "def read():\n    token = 1\n    return token\n";
    let common = looking_for(&[("token", false, MAX_PLAIN_FILES + 1)]);
    let named = files(&[
        ("src/read.py", uses),
        ("src/token.py", "class Token:\n    pass\n"),
    ]);
    let text = map(&named, &common, &Asked::default(), later())
        .unwrap()
        .text;
    assert!(text.contains("src/token.py:1-2 class Token:"), "{text}");
    assert!(!text.contains("src/read.py"), "{text}");
    let unnamed = files(&[
        ("src/read.py", uses),
        ("src/lexer.py", "class Token:\n    pass\n"),
    ]);
    assert!(map(&unnamed, &common, &Asked::default(), later()).is_none());
}

/// A bug report with no code name, whose words appear in no line of code,
/// maps by the file named for one of them: "encoding" is `encoding.ts`, though
/// only import paths spell it.
#[test]
fn a_rare_word_naming_one_source_file_maps_its_outline() {
    let encoding = "const SPACE_RE = / /g;\n\nexport function encode(text: string): string {\n  \
return encodeURI(text);\n}\n\nexport function encodePath(text: string): string {\n  \
return encode(text).replace(SPACE_RE, \"%20\");\n}\n";
    let utils =
        "import { encodePath } from \"./encoding\";\n\nexport function withBase(input: string, \
base: string): string {\n  return encodePath(base + input);\n}\n";
    let files = [
        ("src/encoding.ts", encoding),
        ("src/utils.ts", utils),
        ("src/utility.ts", utils),
    ];
    let (home, _project, root) = project(ON, &files);
    let prompt = "Encoding a path with spaces gives %2520 instead of %20";
    let text = prompt_map(home.path(), &root, prompt).unwrap_or_default();
    assert!(
        text.contains("src/encoding.ts:7-9 export function encodePath(text: string): string {"),
        "{text}"
    );
    // A word no file is named for still places nothing.
    let other = prompt_map(home.path(), &root, "Decoding a path with spaces is wrong");
    assert!(other.is_none_or(|text| !text.contains("src/encoding.ts")));
    // A grab-bag file is never the topic, even when the report names it.
    let generic = prompt_map(home.path(), &root, "Utils behaves incorrectly on Windows");
    assert!(generic.is_none_or(|text| !text.contains("src/utils.ts:")));
    let generic = prompt_map(
        home.path(),
        &root,
        "Utilities behave incorrectly on Windows",
    );
    assert!(generic.is_none_or(|text| !text.contains("src/utility.ts:")));
}

#[test]
fn a_module_constant_the_prompt_names_is_placed() {
    let parser = "import sys\nfrom typing import Final\n\n# Nesting limit.\n\
MAX_INLINE_NESTING: Final = sys.getrecursionlimit()\n\nMAX_KEY_PARTS: Final = 100\n\n\
def parse_inline_table(src, pos, nest_lvl):\n    if nest_lvl > MAX_INLINE_NESTING:\n        \
raise RecursionError\n    return pos\n";
    let (home, _project, root) = project(ON, &[("src/tomli/_parser.py", parser)]);
    let prompt = "Set smaller MAX_INLINE_NESTING to avoid worker thread crash";
    let text = prompt_map(home.path(), &root, prompt).unwrap_or_default();
    assert!(text.contains("src/tomli/_parser.py:5"), "{text}");
    assert!(
        text.contains("MAX_INLINE_NESTING: Final = sys.getrecursionlimit()"),
        "{text}"
    );
}

/// Methods the prompt calls by name, with no class named, come from the
/// class that holds them all: `update()` beside `add()` is the list's
/// `update`, not the dict's that sorts before it.
#[test]
fn called_methods_come_from_the_class_holding_them_all() {
    let dict = "class SortedDict(dict):\n    def update(self, *args):\n        return dict.update(self, *args)\n";
    let list = "class SortedList:\n    def add(self, value):\n        self._items.append(value)\n\n    def update(self, iterable):\n        self._items.extend(sorted(iterable))\n";
    let (home, _project, root) = project(
        ON,
        &[("pkg/sorteddict.py", dict), ("pkg/sortedlist.py", list)],
    );
    let prompt = "Fix update() ordering to be more consistent with add() ordering";
    let text = prompt_map(home.path(), &root, prompt).unwrap_or_default();
    assert!(text.contains("pkg/sortedlist.py:5-6 def update"), "{text}");
    assert!(!text.contains("pkg/sorteddict.py"), "{text}");
}

/// A fix to a method usually has to be made again where another class in the
/// same file overrides it, so that override's first line is listed too,
/// without its code.
#[test]
fn a_named_method_points_at_its_override_in_the_same_file() {
    let list = "class SortedList:\n    def add(self, value):\n        self._items.append(value)\n\n    def update(self, iterable):\n        self._items.extend(sorted(iterable))\n\n\nclass SortedKeyList(SortedList):\n    def update(self, iterable):\n        self._items.extend(sorted(iterable, key=self._key))\n";
    let (home, _project, root) = project(ON, &[("pkg/sortedlist.py", list)]);
    let prompt = "Fix update() ordering to be more consistent with add() ordering";
    let text = prompt_map(home.path(), &root, prompt).unwrap_or_default();
    assert!(text.contains("pkg/sortedlist.py:5-6 def update"), "{text}");
    let first = text
        .find("pkg/sortedlist.py:5-6 def update")
        .unwrap_or(usize::MAX);
    let other = text.find("pkg/sortedlist.py:10-11 def update").unwrap_or(0);
    assert!(
        first < other,
        "the override follows the method it overrides: {text}"
    );
    assert!(!text[first..other].contains("def add"), "{text}");
    let after = &text[other..];
    assert!(
        after.contains("a change to `SortedList.update` usually belongs here too"),
        "{text}"
    );
}

const LIB_RS: &str = "mod error;\nmod parse;\n\npub use crate::error::Error;\n\n\
pub struct Version {\n    pub major: u64,\n}\n";
const ERROR_RS: &str = "use core::fmt;\n\npub struct Error {\n    kind: ErrorKind,\n}\n\n\
pub(crate) enum ErrorKind {\n    UnexpectedEnd,\n    LeadingZero,\n}\n\n\
impl fmt::Display for Error {\n    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {\n\
        f.write_str(\"error\")\n    }\n}\n";
const PARSE_RS: &str = "use crate::error::{Error, ErrorKind};\n\n\
pub fn parse(text: &str) -> Result<u64, Error> {\n    Err(Error::new(ErrorKind::UnexpectedEnd))\n}\n";

/// A prompt word naming a Rust module (`error`) maps into the module's file,
/// not the one-line `mod error;` that only says where it is.
#[test]
fn a_rust_module_named_by_the_prompt_maps_its_own_file() {
    let cargo = ("Cargo.toml", "[package]\nname = \"semver\"\n");
    let (home, _project, root) = project(
        ON,
        &[
            cargo,
            ("src/lib.rs", LIB_RS),
            ("src/error.rs", ERROR_RS),
            ("src/parse.rs", PARSE_RS),
        ],
    );
    let prompt = "Add a dedicated error for parsing Version from an empty string";
    let text = prompt_map(home.path(), &root, prompt).unwrap_or_default();
    assert!(!text.contains("mod error;"), "{text}");
    assert!(
        text.contains("src/error.rs:7-10 pub(crate) enum ErrorKind {"),
        "{text}"
    );
    // A module loaded from elsewhere by `#[path]` keeps its declaration.
    let moved = LIB_RS.replace("mod error;", "#[path = \"errors/all.rs\"]\nmod error;");
    let (home, _project, root) = project(
        ON,
        &[
            cargo,
            ("src/lib.rs", moved.as_str()),
            ("src/error.rs", ERROR_RS),
        ],
    );
    let text = prompt_map(home.path(), &root, prompt).unwrap_or_default();
    assert!(!text.contains("src/error.rs:7-10"), "{text}");
    // A scoped visibility and a trailing comment still declare the module.
    let scoped = LIB_RS.replace("mod error;", "pub(in crate) mod error; // parse errors");
    let (home, _project, root) = project(
        ON,
        &[
            cargo,
            ("src/lib.rs", scoped.as_str()),
            ("src/error.rs", ERROR_RS),
        ],
    );
    let text = prompt_map(home.path(), &root, prompt).unwrap_or_default();
    assert!(
        text.contains("src/error.rs:7-10 pub(crate) enum ErrorKind {"),
        "{text}"
    );
    // `mod outer { mod error; }` loads from `src/outer/`, not `src/error.rs`.
    let nested = LIB_RS.replace("mod error;", "mod outer {\n    mod error;\n}");
    let (home, _project, root) = project(
        ON,
        &[
            cargo,
            ("src/lib.rs", nested.as_str()),
            ("src/error.rs", ERROR_RS),
        ],
    );
    let text = prompt_map(home.path(), &root, prompt).unwrap_or_default();
    assert!(!text.contains("src/error.rs:7-10"), "{text}");
}

const MACROS_RS: &str = r#"/// Return early with an error if a condition is not satisfied.
#[macro_export]
macro_rules! ensure {
    ($cond:expr) => {
        if !$cond {
            return Err($crate::Error::msg("condition failed"));
        }
    };
}

macro_rules! iterator_methods {
    () => {
        fn next(&mut self) -> Option<Self::Item> {
            self.iter.next()
        }
    };
}
"#;

/// A Rust macro is a definition: a prompt naming `ensure!` maps the macro, and
/// a prompt naming the `macros` module outlines its macros, not the functions
/// a macro body writes.
#[test]
fn a_rust_macro_is_a_definition_the_map_can_place() {
    let cargo = ("Cargo.toml", "[package]\nname = \"anyhow\"\n");
    let lib = "#[macro_use]\nmod macros;\n\npub struct Error {\n    msg: String,\n}\n";
    let (home, _project, root) = project(
        ON,
        &[cargo, ("src/lib.rs", lib), ("src/macros.rs", MACROS_RS)],
    );
    for prompt in [
        "Refer to Err by absolute path in `ensure!`",
        "Improve the map/set macros",
    ] {
        let text = prompt_map(home.path(), &root, prompt).unwrap_or_default();
        assert!(
            text.contains("-9 macro_rules! ensure {"),
            "{prompt}: {text}"
        );
        assert!(!text.contains("fn next("), "{prompt}: {text}");
    }
}

/// `Buf` written as code is the `Buf` trait, not the `pub mod buf;` named
/// like it; and a module named by a plain word never stands for the
/// `mod buf_impl;` lines of a `mod.rs` that only lists its modules.
#[test]
fn a_type_written_as_code_is_not_the_module_named_like_it() {
    let cargo = ("Cargo.toml", "[package]\nname = \"bytes\"\n");
    let lib = "pub mod buf;\n\npub struct Bytes {\n    len: usize,\n}\n";
    let listing = "mod buf_impl;\nmod buf_mut;\n\npub use self::buf_impl::Buf;\n";
    let buf_impl = r#"pub trait Buf {
    fn remaining(&self) -> usize;

    fn get_int(&mut self, nbytes: usize) -> i64 {
        0
    }
}
"#;
    let (home, _project, root) = project(
        ON,
        &[
            cargo,
            ("src/lib.rs", lib),
            ("src/buf/mod.rs", listing),
            ("src/buf/buf_impl.rs", buf_impl),
            ("src/buf/buf_mut.rs", "pub trait BufMut {}\n"),
        ],
    );
    let text = prompt_map(home.path(), &root, "`Buf` reads too few bytes").unwrap_or_default();
    assert!(
        text.contains("src/buf/buf_impl.rs:1-7 pub trait Buf {"),
        "{text}"
    );
    assert!(!text.contains("mod buf"), "{text}");
    let text = prompt_map(home.path(), &root, "Speed up the buf module").unwrap_or_default();
    assert!(!text.contains("mod buf_impl;"), "{text}");
}
