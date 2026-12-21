use super::code_words;

#[test]
fn string_and_comment_text_is_blanked_in_place() {
    let code = "x = 'eval'  # run compile\nprint(\"a;b\")";
    let words = code_words(code).unwrap();
    assert_eq!(words.len(), code.len());
    assert_eq!(words, "x = '    '  #            \nprint(\"   \")");
}

#[test]
fn docstring_text_is_blanked_across_lines() {
    let code = "\"\"\"Score the\neval set.\"\"\"\nimport json\n";
    assert_eq!(
        code_words(code).unwrap(),
        "\"\"\"         \n         \"\"\"\nimport json\n"
    );
}

#[test]
fn formatted_string_fields_stay_code() {
    let code = "print(f\"{eval(x)}\")";
    assert_eq!(code_words(code).unwrap(), code);
}

#[test]
fn a_quote_opened_in_a_comment_is_not_trusted() {
    // Python reads the triple quote as comment text and runs `eval`, so a
    // reader that took it for a string would blank real code.
    assert_eq!(code_words("# \"\"\"\neval(x)\n# \"\"\"\n"), None);
}

#[test]
fn readings_that_may_differ_from_python_are_not_trusted() {
    assert_eq!(code_words("label = 'ｅｖａｌ'"), None);
    assert_eq!(code_words("x = f\"{a}#\""), None);
    assert_eq!(code_words("x = f\"{d[\"k\"]}\"\neval(y)"), None);
}
