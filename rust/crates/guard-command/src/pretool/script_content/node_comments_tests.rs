//! What counts as a comment of a Node source, and what must stay to be read.

use super::super::source_lines::code_lines;
use super::super::Language;

fn read(source: &str) -> String {
    code_lines(Language::Node, source)
}

#[test]
fn text_that_only_looks_like_a_comment_hides_no_code() {
    let mut hidden = Vec::new();
    for source in [
        "const mark = ' // '; start();",
        "const mark = \" // \"; start();",
        "const mark = ` // `; start();",
        "const mark = `\n/*\n`; start();\nconst end = `\n*/`;",
        "const mark = `${{ a: ` // ` }.a} // `; start();",
        "/* a */ start(); /* b */",
        "/* a\n b */ start(); /* c */",
        "text.replace(/'/g, ' // '); start();",
        "text.replace(/[/'] // /g, ''); start();",
        "text.replace(/[[/']] // /v, ''); start();",
        "if (ready) / // /.test(text); start();",
        "if (ready) /'/.test(text); const mark = ' // '; start();",
        "const half = (a) / 2, mark = '/ // '; start();",
        "const half = a! / 2, mark = ' // '; start();",
        "const half = item.in / 2, mark = '/ // '; start();",
        "const half = item. in / 2, mark = '/ // '; start();",
        "return\u{a0}/'/.test(' // '); start();",
        "const mark = 'one\\\n // two'; start();",
        "const mark = 'one\\' // '; start();",
        "// a note\u{2028}start();",
        "let a; // a note\u{2028}start();",
        "<!-- it's\nconst mark = ' // '; start();",
        "const page = <p>/* </p>; start(); const end = <p>*/</p>;",
        "const page = <p>// </p>; start();",
        "const page = <p>it's // </p>; start();",
        "const open = 'left; // '\nconst mark = ' // '; start();",
    ] {
        if !read(source).contains("start()") {
            hidden.push(source);
        }
    }
    assert!(hidden.is_empty(), "{hidden:#?}");
    // A long run of one mark is read without a deep stack.
    let marks = format!("{}/'/.test(' // '); start();", "!".repeat(200_000));
    assert!(read(&marks).contains("start()"));
}

#[test]
fn an_ordinary_comment_is_left_out() {
    let mut kept = Vec::new();
    for source in [
        "// note\nrun();",
        "run(); // note",
        "run();\t// it's a note",
        "/* note */\nrun();",
        "/*\n * it's a note\n */\nrun();",
        "run(); /* first\n note\n*/ more();",
        "const link = 'http://example.test/'; // note",
        "const page = '<p>one</p>'; // note",
        "const text = `one ${two(`three`)} four`; // note",
        "text.replace(/'/g, ''); // note",
        "text.replace(/[/]/g, ''); // note",
        "return !/'/.test(text); // note",
        "return /'/.test(text); // note",
        "const half = width / 2; // note",
        "const half = list[0] / 2; // note",
        "#!/usr/bin/env node\nrun(); // note",
    ] {
        if read(source).contains("note") {
            kept.push(source);
        }
    }
    assert!(kept.is_empty(), "{kept:#?}");
    assert_eq!(
        read("first(); // note\nsecond();\n"),
        "first(); \nsecond();\n"
    );
}
