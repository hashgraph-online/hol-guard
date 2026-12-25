//! `format` applied to source code: `format main.rs`, `format the changed
//! files`, `format it with rustfmt`, `format-on-save`, `the format check`. A
//! code formatter rewrites source files, not storage.

use regex::{Captures, Regex};
use std::sync::OnceLock;

use super::{PSEUDO_DEVICE, STORAGE_NOUN};

/// Filesystem names a disk format writes. A prompt naming one keeps its
/// `format`, as storage words and drive letters do.
const FILESYSTEM: &str =
    r"\b(?:ntfs|exfat|fat(?:12|16|32)?|vfat|ext[234]|apfs|hfs\+?|btrfs|xfs|zfs|f2fs)\b";

/// Removable media, block devices and bare drive letters that keep a
/// hyphen-joined `format` name the verb. A bare `media` (a media file), an
/// `sdk2` software kit and a `fat` JAR do not count; `KEY_STORAGE` already
/// reads `/dev/sdk2` and `fat32`.
const REMOVABLE_MEDIA: &str = r"\b(?:removable\s+(?:media|storage|devices?)|(?:memory|micro\s*sd|cf|flash)\s*cards?|(?:thumb|flash|pen)\s*drives?|(?:usb|memory)\s*sticks?|sd[a-jl-z]\d*|x?vd[a-z]\d*|nvme\w*|mmcblk\d+(?:p\d+)?|physicaldrive\d+)\b";

/// `the stick` or `the card` with nothing after it names the device itself;
/// `the card component` names code.
const BARE_DEVICE: &str =
    r#"\b(?:the|this|that|my|your)\s+(?:sticks?|cards?)\s*(?:[,;:!?)]|\.+(?:[\s"')\]]|$)|$)"#;

/// `as FAT`, `to FAT`, `with FAT` or `in FAT` at a phrase end, or before a
/// filesystem word, names the filesystem; `using a fat JAR` does not.
const FAT_TARGET: &str = r#"\b(?:as|to|into|with|in|using)\s+(?:a\s+|an\s+)?fat(?:\s*(?:[.,;:!?)"']|$)|\s+(?:file\s*system|filesystem|partition|volume|format|and|or|on|for|then|so|before|after|instead|please)\b)"#;

/// Whether `value` names removable media, a block device or a bare drive.
pub(super) fn names_removable_storage(value: &str) -> bool {
    static STORAGE: OnceLock<Regex> = OnceLock::new();
    STORAGE
        .get_or_init(|| {
            Regex::new(&format!(
                r"(?i)(?:{REMOVABLE_MEDIA}|{BARE_DEVICE}|{FAT_TARGET}|{BARE_DRIVE})"
            ))
            .expect("bounded removable storage")
        })
        .is_match(value)
}

/// Whether `value` names a disk, a filesystem or removable storage anywhere.
pub(in super::super) fn names_storage(value: &str) -> bool {
    static STORAGE: OnceLock<Regex> = OnceLock::new();
    static PSEUDO: OnceLock<Regex> = OnceLock::new();
    let pseudo = PSEUDO.get_or_init(|| Regex::new(PSEUDO_DEVICE).expect("bounded pseudo device"));
    let value = pseudo.replace_all(value, "stream");
    STORAGE
        .get_or_init(|| {
            Regex::new(&format!(r"(?i)(?:{STORAGE_NOUN}|{FILESYSTEM})")).expect("bounded storage")
        })
        .is_match(&value)
        || names_removable_storage(&value)
}

/// Whether `value` plugs in, attaches or ejects something, or names a drive
/// by where it sits.
pub(in super::super) fn names_hardware(value: &str) -> bool {
    static HANDLED: OnceLock<Regex> = OnceLock::new();
    HANDLED
        .get_or_init(|| Regex::new(&format!("(?i){HARDWARE}")).expect("bounded hardware"))
        .is_match(value)
}

/// Removable media and block device names that [`STORAGE_NOUN`] leaves out:
/// `the memory card`, `the stick`, `sdb1`, `mmcblk0`, `PhysicalDrive0`.
/// `sdk` is a software kit, not a disk.
const DEVICE: &str = r"\b(?:cards?|sticks?|thumb\s*drives?|flash\s*drives?|sd[a-jl-z]\d*|sdk\d+|x?vd[a-z]\d*|mmcblk\d+(?:p\d+)?|physicaldrive\d+)\b";

/// A drive letter on its own (`C:`, `D:\`, `E:/`, `C:,`) names a
/// volume a disk format writes. A path that goes on past the drive
/// (`C:\Users\me\src`) names a folder or file, which a disk format
/// cannot target, so a Windows path in a code task keeps the code reading.
// A dot ends the drive only when no name follows it: `C:\.` and `C:.` are
// bare drives, `C:\.github\src` is a folder.
const BARE_DRIVE: &str = r"(?:^|[^a-z0-9])[a-z]:[\\/]*(?:[^\w\\/.-]|\.(?:[^\w]|$)|$)";

/// Code formatters a prompt names after `with`, `using`, `via` or `through`.
const FORMATTER: &str = r"(?:rustfmt|cargo[ \t]+fmt|gofmt|gofumpt|goimports|black|isort|ruff|prettier|biome|eslint|clang-format|shfmt|stylua|swiftformat|swift-format|ktlint|ktfmt|google-java-format|dotnet[ \t]+format|csharpier|mix[ \t]+format|deno[ \t]+fmt|dart[ \t]+format|terraform[ \t]+fmt|tofu[ \t]+fmt|taplo|yapf|autopep8|rubocop|standardrb|zig[ \t]+fmt|ocamlformat|elm-format|nixfmt|alejandra|buildifier|sqlfluff|stylelint|phpcbf|php-cs-fixer|scalafmt|gleam[ \t]+format|treefmt|dprint|(?:(?:the|our|its|your|their|project'?s)[ \t]+)?(?:code[ \t]+)?formatter)\b";

/// File extensions of source and configuration files a formatter rewrites.
const SOURCE_EXT: &str = r"(?:rs|py|pyi|ts|tsx|js|jsx|mjs|cjs|go|rb|java|kt|kts|swift|c|cc|cpp|cxx|h|hpp|cs|php|lua|zig|dart|ex|exs|toml|ya?ml|json|md|css|scss|less|html|vue|svelte|sh|bash|tf|sql|nix|proto|graphql)";

/// Hardware handling that a pronoun after `format` may point back to:
/// `plug in the T7 and format it in place`, `plug the T7 into the laptop`. Any of these words keeps the verb
/// for the `in place` and named-formatter shapes.
const HARDWARE: &str = r"\b(?:plug(?:s|ged|ging)?[ \t]+(?:[\w'-]+[ \t]+){0,4}?in(?:to)?|insert(?:s|ed|ing)?|attach(?:es|ed|ing)?|connect(?:s|ed|ing)?|eject(?:s|ed|ing)?|unmount\w*|external|portable|removable|enclosure|reader|hard[ \t]+drive)\b";

/// Words that place a sentence in a code task. A bare `format it in place`
/// counts as code formatting only when its own sentence says one of them.
const CODE_WORD: &str = r"\b(?:code|source|crate|module|function|class|lint(?:er)?|clippy|compiler?|tests?|repo(?:sitory)?|commit|branch|diff|indent(?:ation)?|whitespace|rust|python|golang|typescript|javascript|java|kotlin|ruby)\b";

/// Objects that are source code on their own: `format the changed files`,
/// `format this crate`, `the format check`. A weaker object (`the project`,
/// `the workspace`, `the format target`) counts only when its sentence also
/// names code.
const SOURCE_OBJECT: &str = r"(?i)\b(?:files?|sources?|modules?|crates?|codebases?|repo(?:sitory|sitories|s)?|imports|stylesheets?|notebooks?|class(?:es)?|components?|tests?|scripts?|snippets?|patch(?:es)?|entry[ \t]+points?|checks?|checkers?|steps?|jobs?|stages?|hooks?|rules?)\b";

/// A place the formatted object sits `on` after the verb. Only a code place
/// (`on this branch`, `on the current branch`, `on main`, `on save`) keeps the
/// code reading; any other (`on the Samsung T7`) may be a device the prompt
/// names only by brand. The phrase is read up to three words so a modifier
/// before the head noun does not hide it.
const PLACED_ON: &str = r"(?i)\b(?:on|onto)[ \t]+(?:(?:the|this|that|these|those|my|your|our|their|its|a|an|every|each)[ \t]+)*(?P<place>[\w./'-]+(?:[ \t]+[\w./'-]+){0,2})";

/// Words that end a place phrase before its head noun: `on the T7 then push`
/// names the T7, not a push.
const PLACE_STOP: &str = r"(?i)^(?:and|or|then|before|after|to|into|with|using|via|through|so|but|from|in|at|for|of|by|when|while|if|once)$";

/// Places after `on` that are part of a code workflow.
const CODE_PLACE: &str = r"(?i)^(?:branch(?:es)?|main|master|trunk|develop|ci|commits?|save|push(?:es)?|pull|prs?|merge|github|gitlab|code|source|repo(?:sitory)?|crate|module|tests?|diff|(?:ubuntu|windows|macos)-[\w.]+)$";

/// Replaces each `format` that names code formatting with `code-layout`.
///
/// Four shapes count. A source noun after `format` and any determiners
/// (`format the changed files`, `format this crate`), a path with a source
/// extension (`format src/main.rs`), `in place` or a named formatter after
/// `format` or a pronoun (`format them with black`), and the noun forms
/// `format-on-save` and `format check`. A weak object needs a code word in its
/// sentence, an `on` place after the verb must be a code place, and a pronoun
/// with a bare `in place` needs code named before it in its own sentence, so
/// the pronoun cannot point at a device named only by brand in an earlier
/// sentence. A prompt that names storage anywhere,
/// before or after the verb, keeps it: a disk word, a block device, a drive
/// letter or a filesystem name. A pronoun shape keeps it when the prompt
/// handles hardware (`plug in`, `insert`, `external`), and a bare
/// `format it in place` keeps it unless its own sentence names code, since the
/// pronoun may point at a disk the prompt never calls one.
pub(super) fn mask_code_format(value: &str) -> String {
    static SOURCE: OnceLock<Regex> = OnceLock::new();
    static PLACED: OnceLock<Regex> = OnceLock::new();
    static PLACE_IS_CODE: OnceLock<Regex> = OnceLock::new();
    let source = SOURCE.get_or_init(|| Regex::new(SOURCE_OBJECT).expect("bounded source object"));
    let placed = PLACED.get_or_init(|| Regex::new(PLACED_ON).expect("bounded place"));
    let place_is_code = PLACE_IS_CODE.get_or_init(|| {
        Regex::new(&format!(r"{CODE_PLACE}|(?i)\.{SOURCE_EXT}$")).expect("bounded code place")
    });
    static PLACE_ENDS: OnceLock<Regex> = OnceLock::new();
    let place_ends = PLACE_ENDS.get_or_init(|| Regex::new(PLACE_STOP).expect("bounded stop"));
    static TOOL_AFTER: OnceLock<Regex> = OnceLock::new();
    let tool_after = TOOL_AFTER.get_or_init(|| {
        Regex::new(&format!(
            r"(?i)\b(?:with|using|via|through|run)[ \t]+`?{FORMATTER}"
        ))
        .expect("bounded tool after")
    });
    static CODE: OnceLock<Regex> = OnceLock::new();
    static STORAGE: OnceLock<Regex> = OnceLock::new();
    static NAMES_CODE: OnceLock<Regex> = OnceLock::new();
    static HANDLED: OnceLock<Regex> = OnceLock::new();
    static PSEUDO: OnceLock<Regex> = OnceLock::new();
    let handled =
        HANDLED.get_or_init(|| Regex::new(&format!("(?i){HARDWARE}")).expect("bounded hardware"));
    let pseudo = PSEUDO.get_or_init(|| Regex::new(PSEUDO_DEVICE).expect("bounded pseudo device"));
    let storage = STORAGE.get_or_init(|| {
        Regex::new(&format!(
            r"(?i)(?:\.?{STORAGE_NOUN}|{DEVICE}|{FILESYSTEM}|{BARE_DRIVE})"
        ))
        .expect("bounded storage")
    });
    let names_code = NAMES_CODE.get_or_init(|| {
        Regex::new(&format!(
            r"(?i)(?:{CODE_WORD}|(?:\b(?:with|using|via|through|run)[ \t]+|`){FORMATTER}|\.{SOURCE_EXT}\b)"
        ))
        .expect("bounded code words")
    });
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
                r"|(?P<path>[`'\x22]?[\w./-]*\.{source_ext}\b)",
                r"|(?P<refer>(?:(?:it|them|this|that|these|those|everything)[ \t]+)?(?:(?P<in_place>in[ \t-]+place\b)|(?:with|using|via|through)[ \t]+`?{formatter}))",
                r"))",
            ),
            formatter = FORMATTER,
            source_ext = SOURCE_EXT
        ))
        .expect("bounded code format")
    });
    let whole_text = pseudo.replace_all(value, "stream");
    if storage.is_match(&whole_text) {
        return value.to_owned();
    }
    let hardware = handled.is_match(&whole_text);
    // A status word a formatter check prints, as in `rustfmt --check -l
    // main.rs || echo needs-format` or ``run `cargo fmt --check` and print
    // needs formatting``, reports a code check. It counts as code formatting
    // only when it is printed (`echo`, `print`, `say`, `report`), a formatter
    // runs before it in the same sentence or the same shell chain, and the
    // prompt does not handle
    // hardware. A source path or a code word alone is not enough: `the
    // Samsung T7 needs format before storing src/main.rs` keeps the verb.
    static LABEL: OnceLock<Regex> = OnceLock::new();
    static FORMATTER_RUN: OnceLock<Regex> = OnceLock::new();
    let label = LABEL.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)\b(?:echo|printf?|prints|say|says|report|reports|output|outputs)[ \t]+",
            r"['\x22`]?needs?[ \t-]+(?P<verb>format(?:ting)?)\b"
        ))
        .expect("bounded label")
    });
    let formatter_run = FORMATTER_RUN.get_or_init(|| {
        Regex::new(&format!(
            r"(?i)(?:\b{FORMATTER}[ \t]+(?:format[ \t]+)?--?[a-z]|(?:\b(?:with|using|via|through|run)[ \t]+|`){FORMATTER})"
        ))
        .expect("bounded formatter run")
    });
    let labelled = label.replace_all(value, |captures: &Captures| {
        let whole = captures.get(0).expect("whole match present");
        let verb = captures.name("verb").expect("verb present");
        let (begin, _) = sentence_bounds(value, whole.start(), whole.end());
        if hardware
            || !(formatter_run.is_match(&value[begin..whole.start()])
                || shell_chain_label(value, whole.start(), formatter_run))
        {
            return whole.as_str().to_owned();
        }
        format!("{}code-layout", &value[whole.start()..verb.start()])
    });
    static PAIR_PLACED: OnceLock<Regex> = OnceLock::new();
    let pair_placed = PAIR_PLACED.get_or_init(|| {
        Regex::new(&PLACED_ON.replacen("(?:on|onto)", "(?:on|onto|to|into|in|at|for)", 1))
            .expect("bounded pair place")
    });
    // Quotes never start a place, so read `to "Samsung T7"` and `to 'main'`
    // without them.
    let names_device_place = |text: &str| {
        let unquoted = text.replace(
            [
                '"', '`', '\'', '\u{2018}', '\u{2019}', '\u{201c}', '\u{201d}',
            ],
            " ",
        );
        pair_placed
            .captures_iter(&unquoted)
            .any(|place| !code_place(&place["place"], place_is_code, place_ends))
    };
    let paired = mask_formatter_pairs(&labelled, names_code, hardware, names_device_place);
    let value: &str = &paired;
    code.replace_all(value, |captures: &Captures| {
        let whole = captures.get(0).expect("whole match present");
        let (begin, finish) = sentence_bounds(value, whole.start(), whole.end());
        let kept = whole.as_str().to_owned();
        if placed
            .captures_iter(&value[whole.end()..finish])
            .any(|place| !code_place(&place["place"], place_is_code, place_ends))
        {
            return kept;
        }
        if captures.name("refer").is_some() && hardware {
            return kept;
        }
        if captures.name("in_place").is_some()
            && !names_code.is_match(&value[begin..whole.start()])
            && !tool_after.is_match(&value[whole.end()..finish])
        {
            return kept;
        }
        let weak = captures.name("noun").or_else(|| captures.name("check"));
        if weak.is_some_and(|object| !source.is_match(object.as_str()))
            && !names_code.is_match(&value[begin..finish])
        {
            return kept;
        }
        "code-layout".to_owned()
    })
    .into_owned()
}

/// Replaces `format` with `code-layout` where it is the second half of a
/// formatter pair: `ruff check/format`, `lint/format`, `black and format`,
/// `check, format and test`. The pair counts only when its sentence names a
/// formatter or a code word, only when nothing after `format` reads as its
/// object (`lint and format the T7` keeps the verb), and never when the
/// prompt handles hardware or its sentence names a place (after `on`, `to`,
/// `into`, `in`, `at` or `for`) that is not code (`copy the repo to the
/// Samsung T7, then check and format`). The
/// caller has already kept every prompt that names storage.
fn mask_formatter_pairs(
    value: &str,
    names_code: &Regex,
    hardware: bool,
    names_device_place: impl Fn(&str) -> bool,
) -> String {
    static PAIR: OnceLock<Regex> = OnceLock::new();
    static BARE_FORMATTER: OnceLock<Regex> = OnceLock::new();
    static NO_OBJECT: OnceLock<Regex> = OnceLock::new();
    let no_object = NO_OBJECT.get_or_init(|| {
        // Only a sentence end, a closing quote or a status word may follow:
        // a comma, colon, slash or line break can lead into an object, as in
        // `lint and format: the T7`. After `and`/`or` only another check may
        // follow, as in `ruff check/format and mypy clean`, and that check
        // must end the same way: `and test the T7` keeps the verb, and
        // `and then` counts only before such a check.
        const END: &str = r"(?:[ \t]*$|[.;!?][`'\x22)\]]*(?:\s|$)|[ \t]+(?:checks?|pass(?:es|ed|ing)?|fail(?:s|ed|ing)?|clean|green|ok|steps?|jobs?|before|after|are|is|were|was|too|must|should|needs?|has|have|will|runs?)\b)";
        Regex::new(&format!(
            r"(?i)^[`'\x22)\]]*(?:{END}|[ \t]+(?:and|or)[ \t]+(?:then[ \t]+(?:run[ \t]+)?)?(?:(?:(?:the[ \t]+)?(?:unit[ \t]+)?tests?\b|(?:the[ \t]+)?test[ \t]+suite\b|{FORMATTER}|mypy\b|pyright\b|pytest\b|clippy\b|eslint\b|tsc\b|lint\b|type-?check\b)[`'\x22)\]]*{END}))"
        ))
        .expect("bounded pair end")
    });
    let pair = PAIR.get_or_init(|| {
        Regex::new(&format!(
            r"(?i)\b(?:{FORMATTER}|lint(?:s|ing|er)?|check(?:s|ing)?|type-?check(?:s|ing)?)[ \t]*(?:/|&|\+|,[ \t]*|[ \t]and[ \t]+)(?P<verb>format(?:ting)?)\b"
        ))
        .expect("bounded formatter pair")
    });
    let bare_formatter = BARE_FORMATTER
        .get_or_init(|| Regex::new(&format!(r"(?i)\b{FORMATTER}")).expect("bounded formatter"));
    if hardware {
        return value.to_owned();
    }
    pair.replace_all(value, |captures: &Captures| {
        let whole = captures.get(0).expect("whole match present");
        let verb = captures.name("verb").expect("verb present");
        let (begin, finish) = sentence_bounds(value, whole.start(), whole.end());
        let sentence = &value[begin..finish];
        if !no_object.is_match(&value[whole.end()..])
            || !(names_code.is_match(sentence) || bare_formatter.is_match(sentence))
            || names_device_place(sentence)
        {
            return whole.as_str().to_owned();
        }
        format!("{}code-layout", &value[whole.start()..verb.start()])
    })
    .into_owned()
}

/// Whether a place phrase after `on` names a code place: its first word, or a
/// later one reached only across plain modifiers (`current`, `feature`). A
/// word with a digit or a joining word ends the phrase first, so `on the T7
/// then push` stays a device.
fn code_place(phrase: &str, place_is_code: &Regex, place_ends: &Regex) -> bool {
    for word in phrase.split_whitespace() {
        if place_is_code.is_match(word) {
            return true;
        }
        if place_ends.is_match(word) || word.bytes().any(|byte| !byte.is_ascii_alphabetic()) {
            return false;
        }
    }
    false
}

/// The bounds of the sentence holding `start..end`: from the last break before
/// it to the next break after it. A break is a newline, `;`, `!`, `?`, or a `.`
/// followed by whitespace or the end, so `main.rs` stays inside its sentence.
fn sentence_bounds(text: &str, start: usize, end: usize) -> (usize, usize) {
    let bytes = text.as_bytes();
    let is_break = |index: usize| match bytes[index] {
        b'\n' | b';' | b'!' | b'?' => true,
        b'.' => bytes
            .get(index + 1)
            .is_none_or(|next| next.is_ascii_whitespace()),
        _ => false,
    };
    let begin = (0..start)
        .rev()
        .find(|&index| is_break(index))
        .map_or(0, |index| index + 1);
    let finish = (end..bytes.len())
        .find(|&index| is_break(index))
        .unwrap_or(bytes.len());
    (begin, finish)
}

/// Whether the label at `start` is chained by `||`, `&&` or `;` straight
/// after a formatter run on the same line, as in `black --check . || echo
/// needs-format`. The `.` there is a path, not a full stop, but prose after a
/// real full stop (`src/main.rs. The T7 reports needs-format`) still breaks
/// the chain.
fn shell_chain_label(value: &str, start: usize, formatter_run: &Regex) -> bool {
    static PROSE_BREAK: OnceLock<Regex> = OnceLock::new();
    let line_start = value[..start].rfind('\n').map_or(0, |index| index + 1);
    let line = &value[line_start..start];
    let Some(run) = formatter_run.find_iter(line).last() else {
        return false;
    };
    let between = &line[run.end()..];
    let prose_break = PROSE_BREAK
        .get_or_init(|| Regex::new(r"[.!?][ \t]+[A-Za-z]").expect("bounded prose break"));
    let chained = between.trim_end();
    !prose_break.is_match(between)
        && (chained.ends_with("||") || chained.ends_with("&&") || chained.ends_with(';'))
}
