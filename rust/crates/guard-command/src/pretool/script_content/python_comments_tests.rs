use super::without;
use crate::pretool::script_content::{
    python_network,
    source_lines::{code_line_views, code_lines},
    Language,
};

#[track_caller]
fn assert_code(source: &str, expected: &str) {
    let read = without(source);
    assert_eq!(read.code, expected, "{source}");
    assert!(read.settled, "{source}");
}

#[track_caller]
fn assert_unsettled(source: &str, expected: &str) {
    let read = without(source);
    assert_eq!(read.code, expected, "{source}");
    assert!(!read.settled, "{source}");
}

#[test]
fn comments_beside_a_triple_quoted_string_are_left_out() {
    assert_code(
        "\"\"\"Notes.\n\n# kept: 'text' \"\"\"\nx = 1  # like \"a/b\"\n",
        "\"\"\"Notes.\n\n# kept: 'text' \"\"\"\nx = 1  \n",
    );
    assert_code("# it's\n'''a''' # b\nb = 2", "\n'''a''' \nb = 2");
    assert_code("x = '#' + \"\\\"#\" # y", "x = '#' + \"\\\"#\" ");
    // A backslash keeps the quote after it in a raw string as well.
    assert_code("x = r'\\'#' # y", "x = r'\\'#' ");
    assert_code("x = 'a\\\n#b' # y", "x = 'a\\\n#b' ");
    assert_code("# naïve “x”\nx = 'é#' # é", "\nx = 'é#' ");
}

#[test]
fn a_comment_after_a_formatted_string_or_a_brace_is_left_out() {
    for code in [
        "x = {} ",
        "x = f'{a}' ",
        "x = f'{{#}}' ",
        "x = f'\\{a}' ",
        "x = f\"{a['#']}\" ",
        "x = f\"{', '.join(a)}\" ",
        "x = f'{a:#x}' ",
        "x = f'{a[1:2]!r:>{width}}' ",
        "x = rf\"\"\"{a}\n#\"\"\" ",
    ] {
        assert_code(&format!("{code}# \"y\"\nz = 1"), &format!("{code}\nz = 1"));
    }
}

#[test]
fn a_comment_that_holds_a_triple_quote_is_kept() {
    for source in ["'''a''' # '''; b\n", "# \"\"\"\nx = 1\n"] {
        assert_code(source, source);
    }
    assert_code("# a\nx = 1 # \"\"\"\n# b", "\nx = 1 # \"\"\"\n");
}

/// Before Python 3.12 the string ends at the inner quote, and since then the
/// field goes on: one version runs what the other takes for a comment.
#[test]
fn a_string_python_versions_read_differently_keeps_the_rest() {
    for source in [
        "x = f'{a['#']}' # y",
        "x = f'{a[\"\\'#\"]}' # y",
        "x = f'''{a # b\n}''' # y",
        "x = f'''{'''#'''}''' # y",
        "x = f\"{f'{a}'}\" # y",
        "x = f\"{a:'>4}\" # y",
        "x = f'}' # y",
        "x = 'open # y\nz = 1 # z",
        "x = \"\"\"open # y",
        "x = f'{open # y",
    ] {
        assert_unsettled(source, source);
    }
    assert_unsettled("a = 1 # b\nx = 'open # y", "a = 1 \nx = 'open # y");
}

#[test]
fn a_source_whose_bytes_may_not_say_what_they_show_is_kept() {
    for source in [
        "# coding: utf-7\nx = 1 # +AAo-import socket",
        "#!/usr/bin/env python3\n# -*- coding: raw_unicode_escape -*-\n# \\u000aimport socket",
        "x = 1 # a\0b",
    ] {
        assert_unsettled(source, source);
    }
}

#[test]
fn code_next_to_a_comment_or_a_string_that_looks_like_one_is_still_read() {
    for source in [
        "\"\"\"Notes.\"\"\"\n# a\nimport socket\n",
        "\"\"\"Notes.\"\"\"\n# a\rimport socket\n",
        "\"\"\"Notes.\"\"\"\n# a \\\nimport socket\n",
        "x = \"\"\"\n# a\"\"\"; import socket\n",
        "x = \"\"\"a\"\"\" '#'; import socket\n",
        "x = f\"\"\"{a}#\"\"\"; import socket\n",
        "x = f\"\"\"{'#'}\"\"\"; import socket\n",
        "x = f'{a['#']}'; import socket\n",
        "x = '''\\'''#'''; import socket\n",
    ] {
        let code = code_lines(Language::Python, source);
        assert!(python_network(&code), "{source:?} -> {code:?}");
    }
}

/// The comment above holds the only triple quote. Without it nothing else in
/// the text says that a quote may close a string opened on an earlier line.
#[test]
fn a_string_left_open_on_an_earlier_line_hides_no_code_behind_a_removed_comment() {
    for tail in [
        "x = f\"{(\n0\n)}#\"; import socket\n",
        "x = f\"{(\n0\n)}\"; import socket; y = '\"'\n",
        "x = f'{(\n0\n)}#'; import socket\n",
        // Early 3.12 releases let the format continue on the next line.
        "x = f\"{0:\n#}\"; import socket\n",
        "x = f\"{0:\n#}\"; y = \\\n1; import socket\n",
    ] {
        for source in [tail.to_owned(), format!("# \"\"\"\n{tail}")] {
            let code = code_lines(Language::Python, &source);
            assert!(python_network(&code), "{source:?} -> {code:?}");
        }
    }
}

#[test]
fn a_continued_line_is_joined_only_where_the_code_continues() {
    let views = code_line_views(Language::Python, "x = 1 # a \\\ny = 2\n");
    assert_eq!(views, ["x = 1 \ny = 2\n"]);
    let views = code_line_views(Language::Python, "x = \\\n1 # \"a/b\"\n");
    assert_eq!(views, ["x = \\\n1 \n", "x = 1 \n"]);
    // The string ends above the comment, or on its line.
    let views = code_line_views(Language::Python, "x = '''a\\\nb'''\n# c; y\n");
    assert_eq!(views, ["x = '''a\\\nb'''\n\n", "x = '''ab'''\n\n"]);
    let code = code_lines(Language::Python, "x = '''a\\\nb\n# '''; import socket\n");
    assert!(python_network(&code), "{code:?}");
}
