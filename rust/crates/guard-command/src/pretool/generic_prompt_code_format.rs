//! `format` applied to source code: `format main.rs`, `format the changed
//! files`, `format it in place`, `format it with rustfmt`, `format-on-save`,
//! `the format check`. A code formatter rewrites source files, not storage.

use regex::{Captures, Regex};
use std::sync::OnceLock;

use super::{PSEUDO_DEVICE, STORAGE_NOUN};

/// Filesystem names a disk format writes. A sentence naming one keeps its
/// `format`, as storage words and drive letters do.
const FILESYSTEM: &str =
    r"\b(?:ntfs|exfat|fat(?:12|16|32)?|vfat|ext[234]|apfs|hfs\+?|btrfs|xfs|zfs|f2fs|refs|swap)\b";

/// Code formatters a prompt names after `with`, `using`, `via` or `through`.
const FORMATTER: &str = r"(?:rustfmt|cargo[ \t]+fmt|gofmt|gofumpt|goimports|black|isort|ruff|prettier|biome|eslint|clang-format|shfmt|stylua|swiftformat|swift-format|ktlint|ktfmt|google-java-format|dotnet[ \t]+format|csharpier|mix[ \t]+format|deno[ \t]+fmt|dart[ \t]+format|terraform[ \t]+fmt|tofu[ \t]+fmt|taplo|yapf|autopep8|rubocop|standardrb|zig[ \t]+fmt|ocamlformat|elm-format|nixfmt|alejandra|buildifier|sqlfluff|stylelint|phpcbf|php-cs-fixer|scalafmt|gleam[ \t]+format|treefmt|dprint|(?:(?:the|our|its|your|their|project'?s)[ \t]+)?(?:code[ \t]+)?formatter)\b";

/// Replaces each `format` that names code formatting with `code-layout`.
///
/// Four shapes count. A source noun after `format` and any determiners
/// (`format the changed files`, `format this crate`), a path with a source
/// extension (`format src/main.rs`), `in place` or a named formatter after
/// `format` or a pronoun (`format it in place`, `format them with black`),
/// and the noun forms `format-on-save` and `format check`. A sentence that
/// names storage, a drive letter or a filesystem name from `format` on keeps
/// the verb: `format the files on the USB drive`, `format the file system`.
/// `in place` and a formatter name may follow a pronoun that points back at an
/// earlier sentence, so those keep the verb when storage appears anywhere in
/// the text.
pub(super) fn mask_code_format(value: &str) -> String {
    static CODE: OnceLock<Regex> = OnceLock::new();
    static SENTENCE: OnceLock<Regex> = OnceLock::new();
    static ANYWHERE: OnceLock<Regex> = OnceLock::new();
    static PSEUDO: OnceLock<Regex> = OnceLock::new();
    let pseudo = PSEUDO.get_or_init(|| Regex::new(PSEUDO_DEVICE).expect("bounded pseudo device"));
    let storage =
        format!(r"(?:\.?{STORAGE_NOUN}|{FILESYSTEM}|(?:^|[^a-z0-9])[a-z]:(?:[\\/]|\s|$))");
    let sentence = SENTENCE.get_or_init(|| {
        Regex::new(&format!(r"(?i)^(?:[^.;!?\n]|\.\S)*?{storage}"))
            .expect("bounded code format sentence")
    });
    let anywhere = ANYWHERE
        .get_or_init(|| Regex::new(&format!("(?i){storage}")).expect("bounded storage anywhere"));
    let code = CODE.get_or_init(|| {
        Regex::new(&format!(
            concat!(
                r"(?i)\bformat(?:s|ted|ting)?(?:",
                r"(?P<save>[ \t-]+on[ \t-]+save\b)",
                r"|(?P<check>[ \t-]+(?:checks?|checkers?|steps?|jobs?|stages?|hooks?|targets?|tasks?|rules?|config(?:uration)?s?|settings?)\b)",
                r"|[ \t]+(?:",
                r"(?P<noun>(?:(?:the|this|that|these|those|its|your|our|my|their|each|every|all|any|whole|entire|changed|modified|staged|new|edited)[ \t]+)*",
                r"(?:(?:rust|python|go|typescript|javascript|java|kotlin|swift|ruby|css|sql|shell|source|code|test|changed|modified|staged|new|edited)[ \t]+)?",
                r"(?:files|file\b(?:[ \t]+in[ \t-]+place)?|sources?|source[ \t]+files?|modules?|crates?|packages?|entry[ \t]+points?|projects?|workspaces?|codebases?|repo(?:sitory|sitories|s)?|changes|imports|stylesheets?|manifests?|notebooks?|class(?:es)?|components?|tests?|scripts?|snippets?|patch(?:es)?)\b)",
                r"|(?P<path>[`'\x22]?[\w./-]*\.(?:rs|py|pyi|ts|tsx|js|jsx|mjs|cjs|go|rb|java|kt|kts|swift|c|cc|cpp|cxx|h|hpp|cs|php|lua|zig|dart|ex|exs|toml|ya?ml|json|md|css|scss|less|html|vue|svelte|sh|bash|tf|sql|nix|proto|graphql)\b)",
                r"|(?P<refer>(?:(?:it|them|this|that|these|those|everything)[ \t]+)?(?:in[ \t-]+place\b|(?:with|using|via|through)[ \t]+`?{formatter}))",
                r"))",
            ),
            formatter = FORMATTER
        ))
        .expect("bounded code format")
    });
    let whole_text = pseudo.replace_all(value, "stream");
    code.replace_all(value, |captures: &Captures| {
        let whole = captures.get(0).expect("whole match present");
        let from = pseudo.replace_all(&value[whole.start()..], "stream");
        let referential = captures.name("refer").is_some();
        if sentence.is_match(&from) || (referential && anywhere.is_match(&whole_text)) {
            return whole.as_str().to_owned();
        }
        "code-layout".to_owned()
    })
    .into_owned()
}
