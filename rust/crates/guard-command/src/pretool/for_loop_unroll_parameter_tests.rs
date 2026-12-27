use super::evaluated_bodies;

fn bodies(rest: &str, words: &[&str]) -> Option<Option<Vec<String>>> {
    let words: Vec<String> = words.iter().map(|word| word.to_string()).collect();
    evaluated_bodies(rest, "f", &words)
}

fn one(rest: &str, word: &str) -> Option<String> {
    bodies(rest, &[word])
        .flatten()
        .map(|mut bodies| bodies.remove(0))
}

#[test]
fn each_pass_writes_out_the_trimmed_value() {
    assert_eq!(
        bodies(
            r#" head -3 "$f" > "${f%.csv}.txt"; done"#,
            &["report.csv", "notes.csv"]
        ),
        Some(Some(vec![
            r#" head -3 "$f" > "report.txt"; done"#.to_string(),
            r#" head -3 "$f" > "notes.txt"; done"#.to_string(),
        ]))
    );
    for (rest, word, expected) in [
        (
            " echo ${f#src/}; done",
            "src/app/main.rs",
            " echo app/main.rs; done",
        ),
        (
            " echo ${f##*/}; done",
            "src/app/main.rs",
            " echo main.rs; done",
        ),
        (
            " echo ${f#*/}; done",
            "src/app/main.rs",
            " echo app/main.rs; done",
        ),
        (
            " echo ${f%/*}; done",
            "src/app/main.rs",
            " echo src/app; done",
        ),
        (" echo ${f%%/*}; done", "src/app/main.rs", " echo src; done"),
        (" echo ${f%.?s}; done", "main.rs", " echo main; done"),
        (
            " echo \"${f:--}\"; done",
            "main.rs",
            " echo \"main.rs\"; done",
        ),
        (" echo ${f-none}; done", "main.rs", " echo main.rs; done"),
        (" echo ${f:+set}; done", "main.rs", " echo set; done"),
        (
            " echo ${f/main/lib}; done",
            "main.main.rs",
            " echo lib.main.rs; done",
        ),
        (
            " echo ${f//main/lib}; done",
            "main.main.rs",
            " echo lib.lib.rs; done",
        ),
        (" echo ${f#main.rs}; done", "main.rs", " echo ; done"),
        (" echo ${f%.md}; done", "main.rs", " echo main.rs; done"),
    ] {
        assert_eq!(one(rest, word).as_deref(), Some(expected), "{rest} {word}");
    }
}

#[test]
fn a_body_without_an_operator_is_left_to_the_reference_reader() {
    assert_eq!(bodies(" echo ${f} $f ${file}; done", &["a"]), Some(None));
    assert_eq!(bodies(" echo '${f#a}'; done", &["ab"]), Some(None));
    assert_eq!(
        one(" echo ${f} ${f%.txt}; done", "notes.txt").as_deref(),
        Some(" echo ${f} notes; done")
    );
}

#[test]
fn oversized_parameter_body_keeps_its_review_before_expansion() {
    let large = format!(
        " echo ${{f%.txt}} {}; done",
        "x".repeat(super::super::MAX_BODY_BYTES)
    );
    assert_eq!(bodies(&large, &["notes.txt", "readme.txt"]), None);
    assert_eq!(
        one(" echo ${f%.txt}; done", "notes.txt").as_deref(),
        Some(" echo notes; done")
    );
}

#[test]
fn an_expansion_this_does_not_evaluate_keeps_its_review() {
    for (rest, word) in [
        (" echo ${f:1:2}; done", "abcd"),
        (" echo ${f^^}; done", "abcd"),
        (" echo ${f:=x}; done", "abcd"),
        (" echo ${f:?gone}; done", "abcd"),
        (" echo ${f#$HOME}; done", "abcd"),
        (" echo ${f#[ab]}; done", "abcd"),
        (" echo ${f%\"x\"}; done", "abcd"),
        (" echo ${f:-$(id)}; done", "abcd"),
        (" echo ${f:-~}; done", "abcd"),
        (" echo ${f/a/=}; done", "abcd"),
        (" cat <<EOF\n${f#a}\nEOF\n done", "abcd"),
        (" echo ${f#a} $((1+2)); done", "abcd"),
        // zsh anchors a leading `%` or `#` in the replace-all form.
        (" cat ${f//%cfg.txt/x}; done", "cfg.txt"),
        (" cat ${f//#cfg/x}; done", "cfg.txt"),
        // Bare before a redirection, digits would turn into a descriptor.
        (" echo ok | cat ${f:+2}>&1; done", "2"),
        (" echo ${f:-x}>out.txt; done", "2"),
        (" cat 2${f:+}<in.txt; done", "2"),
        (r#" echo "$${f:+v}"; done"#, "x"),
        (" echo ${f:+name}=value; done", "x"),
        (" echo ${f:+}2>/dev/null; done", "x"),
        (" echo ${f:+1}2>/dev/null; done", "x"),
        (" ${f:+X}Y=1 ls; done", "x"),
        (" ${f:+}! printf example; done", "x"),
        (" echo ~${f:+/}; done", "x"),
        (" echo ~+${f:+/}; done", "x"),
        // A substitution inside double quotes quotes on its own.
        (" echo \"$(printf %s ${f:+2}>&1)\"; done", "x"),
        (" echo \"`printf %s ${f:+2}>&1`\"; done", "x"),
        (" echo \"$(cat '${f:+README.md}')\"; done", "x"),
        (" echo \"`cat '${f:+README.md}'`\"; done", "x"),
    ] {
        assert_eq!(bodies(rest, &[word]), None, "{rest}");
    }
}

/// A value a shell would expand once written out bare keeps the review:
/// `~1` names a directory-stack entry and zsh reads `=name` as a command path.
#[test]
fn a_value_that_would_expand_when_written_out_keeps_its_review() {
    assert_eq!(bodies(" echo ${f#HEAD}; done", &["HEAD~1"]), None);
    assert_eq!(bodies(" echo ${f#a}; done", &["a=ls"]), None);
}

#[test]
fn an_empty_value_does_not_expose_a_new_expansion() {
    assert_eq!(bodies(" echo ${f:+}~/notes.txt; done", &["x"]), None);
    assert_eq!(
        one(" echo ${f:+}; done", "x").as_deref(),
        Some(" echo ; done")
    );
    assert_eq!(
        one(" echo ${f:+}x>/dev/null; done", "x").as_deref(),
        Some(" echo x>/dev/null; done")
    );
}

#[test]
fn wildcard_trim_work_is_shared_across_passes() {
    let word = "a.txt";
    let pattern = "*.txt";
    let mut trim_work = (pattern.len() + 1) * (word.len() + 1).pow(2);
    assert_eq!(
        super::trim_prefix(word, pattern, true, &mut trim_work),
        Some("")
    );
    assert_eq!(trim_work, 0);
    assert_eq!(
        super::trim_suffix(word, pattern, true, &mut trim_work),
        None
    );
    assert_eq!(
        super::trim_suffix(word, ".txt", false, &mut trim_work),
        Some("a")
    );
    assert_eq!(trim_work, 0);
}

/// A quoted value before a redirection stays one argument, as written.
#[test]
fn a_quoted_value_before_a_redirection_is_written_out() {
    assert_eq!(
        one(" echo \"${f:-x}\">out.txt; done", "2").as_deref(),
        Some(" echo \"2\">out.txt; done")
    );
}

#[test]
fn unquoted_braces_keep_parameter_projection_under_review() {
    assert_eq!(bodies(" echo {${f:+word}}>out.txt; done", &["x"]), None);
    assert_eq!(bodies(" echo {${f:+a,b}}; done", &["x"]), None);
    assert_eq!(
        one(r#" echo "{${f:+word}}">out.txt; done"#, "x").as_deref(),
        Some(r#" echo "{word}">out.txt; done"#)
    );
    assert_eq!(
        one(r#" echo "{${f:+a,b}}"; done"#, "x").as_deref(),
        Some(r#" echo "{a,b}"; done"#)
    );
}
