//! Comment stripping and statement splitting for script source, so a path
//! named in a note is not read as one the script opens and an inline
//! statement is scanned on its own line.

use super::Language;

/// The source without ordinary comments, so a path in a note is not
/// mistaken for one the script opens. Python comment markers inside quoted
/// strings are not comments: truncating there would hide later statements.
/// `python_comments` pairs the quotes of the whole source. When it cannot
/// settle where a string ends, every line it kept stays whole and splits at
/// every semicolon, erring toward review.
pub(super) fn code_lines(language: Language, source: &str) -> String {
    code_line_views(language, source).join("\n")
}

/// The views of `source` that `code_lines` puts one after the other, each a
/// whole program of its own: the physical lines without comments and, when a
/// Python line ends in a backslash, the source with those lines joined. A
/// screen that reads statement structure, such as where a docstring starts,
/// reads each view apart: read together, the joined copy's module docstring
/// follows the physical copy's last statement and no longer starts the file.
pub(super) fn code_line_views(language: Language, source: &str) -> Vec<String> {
    let marker = match language {
        Language::Python => "#",
        Language::Node => "//",
    };
    // Python treats bare CR, LF and CRLF as physical line boundaries.
    // Preserve those boundaries before stripping comments to avoid hiding code.
    let normalized: std::borrow::Cow<'_, str> = if source.contains('\r') {
        std::borrow::Cow::Owned(source.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        std::borrow::Cow::Borrowed(source)
    };
    // Whatever comment is left after this follows a string whose end is
    // uncertain. The comments that went may have held the only triple quote,
    // so the scan itself has to say that the rest is not settled.
    let (normalized, settled) = match language {
        Language::Python => {
            let read = super::python_comments::without(&normalized);
            (read.code, read.settled)
        }
        Language::Node => (std::borrow::Cow::Borrowed(&*normalized), true),
    };
    let opaque_python = language == Language::Python
        && (!settled
            || normalized.contains("\"\"\"")
            || normalized.contains("'''")
            || normalized.contains("\\\n"));
    let mut code = String::with_capacity(normalized.len());
    let mut in_block = false;
    for line in normalized.lines() {
        let trimmed = line.trim_start();
        if language == Language::Node && (in_block || trimmed.starts_with("/*")) {
            in_block = !trimmed.contains("*/");
            if in_block || trimmed.trim_end().ends_with("*/") {
                continue;
            }
        }
        if language == Language::Node && trimmed.starts_with(marker) {
            continue;
        }
        let end = match language {
            Language::Python if opaque_python => line.len(),
            Language::Python => python_comment_end(line),
            Language::Node => line
                .match_indices(marker)
                .find(|(at, _)| line[..*at].ends_with([' ', '\t']))
                .map_or(line.len(), |(at, _)| at),
        };
        // Python inline commands can put statements on one line.
        match language {
            // Continued strings, triple quotes and f-strings make quote state
            // across physical lines uncertain. Split every semicolon in this
            // case, even if it looks quoted, rather than hide a later import.
            // A line that starts with `#` and holds no triple quote is never
            // code: it is a comment, or text inside a triple-quoted string.
            // Splitting it would turn the rest of a licence line such as
            // `SERVICES; LOSS OF USE ... )` into code whose stray bracket
            // hides later docstrings. A triple quote on the line can close a
            // string and start code, so that line still splits, and so does
            // every line of a source whose strings are not settled.
            Language::Python
                if opaque_python
                    && settled
                    && trimmed.starts_with('#')
                    && !line.contains("\"\"\"")
                    && !line.contains("'''") =>
            {
                code.push_str(line);
            }
            Language::Python if opaque_python => {
                code.push_str(&line[..end].replace(';', "\n"));
            }
            Language::Python => code.push_str(&split_statements(&line[..end])),
            Language::Node => code.push_str(&line[..end]),
        }
        code.push('\n');
    }
    if language == Language::Python && normalized.contains("\\\n") {
        // Explicit backslash-newline joins Python tokens, including an import
        // keyword and its module name. Inspect the joined form *in addition*
        // to physical lines: a backslash in a Python comment does not join
        // the next line, which may itself contain an executable import.
        // Keep comments and split semicolons in the extra scan so no
        // apparent quote boundary can hide a sensitive operation.
        let joined = normalized.replace("\\\n", "");
        return vec![code, split_joined(&joined, settled)];
    }
    vec![code]
}

/// The joined copy with every `;` starting a new line, except on a line that
/// starts with `#` and holds no triple quote. As in the physical lines, in a
/// settled source such a line is a comment or text inside a string, never
/// code, and splitting a licence line such as `PROFITS; OR BUSINESS
/// INTERRUPTION) HOWEVER` turns its rest into code whose stray bracket hides
/// every later docstring.
fn split_joined(joined: &str, settled: bool) -> String {
    joined
        .split('\n')
        .map(|line| {
            let note = settled
                && line.trim_start().starts_with('#')
                && !line.contains("\"\"\"")
                && !line.contains("'''");
            if note {
                line.to_owned()
            } else {
                line.replace(';', "\n")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Find a Python comment boundary only when it is outside an ordinary
/// single- or double-quoted string. Ambiguous syntax is not stripped:
/// keeping more source can cause review, but cannot hide a later operation.
fn python_comment_end(line: &str) -> usize {
    if line.contains("\"\"\"") || line.contains("'''") || line.contains('{') {
        return line.len();
    }
    let (mut quote, mut escaped) = (None, false);
    for (offset, character) in line.char_indices() {
        match quote {
            Some(_) if escaped => escaped = false,
            Some(_) if character == '\\' => escaped = true,
            Some(open) if character == open => quote = None,
            Some(_) => {}
            None if matches!(character, '\'' | '"') => quote = Some(character),
            None if character == '#' => return offset,
            None => {}
        }
    }
    line.len()
}

/// A Python line with each `;` outside a string literal starting a new line.
/// A line whose strings this cannot follow, with a triple quote, an f-string
/// field or a string left open, splits at every `;`, which only finds more.
fn split_statements(line: &str) -> String {
    let everywhere = || line.replace(';', "\n");
    if line.contains("\"\"\"") || line.contains("'''") || line.contains('{') {
        return everywhere();
    }
    let mut split = String::with_capacity(line.len());
    let (mut quote, mut escaped) = (None, false);
    for character in line.chars() {
        match quote {
            Some(_) if escaped => escaped = false,
            Some(_) if character == '\\' => escaped = true,
            Some(open) if character == open => quote = None,
            Some(_) => {}
            None if matches!(character, '\'' | '"') => quote = Some(character),
            None if character == ';' => {
                split.push('\n');
                continue;
            }
            None => {}
        }
        split.push(character);
    }
    if quote.is_some() {
        return everywhere();
    }
    split
}

#[cfg(test)]
mod normalization_tests {
    use super::code_lines;
    use crate::pretool::script_content::{python_network, Language};

    #[test]
    fn python_bare_carriage_return_does_not_hide_network_imports() {
        let code = code_lines(Language::Python, "print(1) #\rimport socket\n");
        assert!(python_network(&code));
        let code = code_lines(Language::Python, "marker = \" #\"; import socket\r");
        assert!(python_network(&code));
    }

    #[test]
    fn python_continued_string_does_not_hide_an_inline_network_import() {
        // Python joins the physical lines before parsing this statement.
        // A quote in the comment must not pair with the continued string.
        let source = concat!("marker = \"a\\\n", "b\"; import socket # \"\n");
        let code = code_lines(Language::Python, source);
        assert!(python_network(&code), "normalized source: {code:?}");
    }

    #[test]
    fn python_hash_line_that_closes_a_string_still_splits() {
        for source in [
            "x = \"\"\"\n# a\"\"\"; import socket\n",
            "x = '''\n# a'''; import socket\n",
        ] {
            let code = code_lines(Language::Python, source);
            assert!(python_network(&code), "normalized source: {code:?}");
        }
    }

    #[test]
    fn python_explicit_continuation_cannot_hide_imports_or_following_line() {
        for source in [
            concat!("import \\", "\n socket\n"),
            concat!("import so\\", "\ncket\n"),
            concat!("from \\", "\n socket import create_connection\n"),
            concat!("print(1) #\\", "\nimport socket\n"),
        ] {
            let code = code_lines(Language::Python, source);
            assert!(python_network(&code), "normalized source: {code:?}");
        }
    }
}
