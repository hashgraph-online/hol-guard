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
        "const half = item./* a */in / 2, mark = '/ // '; start();",
        "const half = item. // a\n /* b */ in / 2, mark = '/ // '; start();",
        "const half = item.in /* a */ ! / 2, mark = '/ // '; start();",
        "const half = item./* a */in ! /* b */ ! / 2, mark = '/ // '; start();",
        "return\u{a0}/'/.test(' // '); start();",
        "a/\u{b}\"/ /*\"; start(); // */",
        "const half = item.in\u{b}/ 2, mark = '/ // '; start();",
        "const half = item.\u{b}in / 2, mark = '/ // '; start();",
        "const mark = 'one\\\n // two'; start();",
        "const mark = 'one\\' // '; start();",
        "// a note\u{2028}start();",
        "let a; // a note\u{2028}start();",
        "<!-- it's\nconst mark = ' // '; start();",
        "const page = <p>/* </p>; start(); const end = <p>*/</p>;",
        "const page = <p>// </p>; start();",
        "const page = <p>it's // </p>; start();",
        "const page = <p>\n/*\n{start()}\n*/\nit's\n</p>;",
        "const page = <p>/* {start()} */ it's </p>; const end = 'one';",
        "const page = <p>/* {start()} */ it's < /p>; const end = 'one';",
        "const page = <p>/* {start()} */ it's < // a\n /p>;\nconst end = 'one';",
        "const page = <p>/* {start()} */<b title='one' / ></p>;",
        "const page = <b title={/'/} / // a\n>; const mark = ' // '; start();",
        "if (ready) <p>/* {start()} */ it's </p>; const end = 'one';",
        "var found\n<p>/* {start()} */ it's </p>; const end = 'one';",
        "const page = () => <>/* {start()} */ it's </>; const end = 'one';",
        "const open = 'left; // '\nconst mark = ' // '; start();",
        "#!/usr/bin/env node /*\nstart(); /* b */",
        "\u{feff}#!/usr/bin/env node /*\nstart(); /* b */",
        "for (;;) { break\n/[/*]/.test(text); } start(); /* b */",
        "for (;;) { continue\n/[/*]/.test(text); } start(); /* b */",
        "each: for (;;) { break each\n/[/*]/.test(text); } start(); /* b */",
        "each: for (;;) { break each /* a\n */ /[/*]/.test(text); } start(); /* b */",
        "var found\n/[/*]/.test(text); start(); /* b */",
        "var é\n/[/*]/.test(text); start(); /* b */",
        "import 'one'\n/[/*]/.test(text); start(); /* b */",
        "debugger\u{2028}/[/*]/.test(text); start(); /* b */",
        "class A extends /[/*]/.constructor {} start(); /* b */",
        "const half = 1. / 2, mark = '/ // '; start();",
        "const half = make<Item> / 2, mark = '/ // '; start();",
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
        "if (count < limit) show('<p>one</p>'); // note",
        "const kept = new Map<string, string>(); show('<p>one</p>'); // note",
        "if (now() < limit) show('one'); // note",
        "// note\nconst page = <p>it's</p>;",
        "const text = `one ${two(`three`)} four`; // note",
        "text.replace(/'/g, ''); // note",
        "text.replace(/[/]/g, ''); // note",
        "return !/'/.test(text); // note",
        "return /'/.test(text); // note",
        "return /* a */ /'/.test(text); // note",
        "return /* a */ ! /* b */ /'/.test(text); // note",
        "const half = width / 2; // note",
        "const half = list[0] / 2; // note",
        "#!/usr/bin/env node\nrun(); // note",
        "\u{feff}#!/usr/bin/env node\nrun(); // note",
        "const half = width\n  / 2;\nrun(); // note",
        "for (;;) { break\n} // note",
        "const test = () => /'/.test(text); // note",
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
