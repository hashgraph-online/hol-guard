//! Heredoc scanner regression tests.

use crate::shell_structure::{
    extract_heredocs, mask_complete_heredocs, mask_heredoc_bodies, mask_shell_comments,
};

#[test]
fn here_strings_do_not_mask_following_package_commands() {
    for word in ["EOF", "'EOF'", "\"EOF\"", "x"] {
        for prefix in ["cat ", "printf 'é🙂' | cat ", "printf \\é | cat "] {
            let command = format!("{prefix}<<<{word}\nnpm install lodash");
            let heredocs = extract_heredocs(&command);
            assert!(heredocs.is_empty(), "{command}");
            assert_eq!(mask_heredoc_bodies(&command, &heredocs), command);
        }
    }
}

/// Bash joins every part of the delimiter word, quoted or not, so the
/// heredoc closes only on the whole word.
#[test]
fn a_delimiter_joins_every_part_of_its_word() {
    for (declaration, delimiter, quoted) in [
        ("'EOF'foo", "EOFfoo", true),
        ("EOF'foo'", "EOFfoo", true),
        ("EOF\"foo\"", "EOFfoo", true),
        ("E\\OF", "EOF", true),
        ("EOF.txt", "EOF.txt", false),
        ("'EOF'", "EOF", true),
        ("EOF", "EOF", false),
    ] {
        let command = format!("cat <<{declaration} > f\nEOF\nbody\n{delimiter}\nls");
        let heredocs = extract_heredocs(&command);
        assert_eq!(heredocs.len(), 1, "{command}");
        assert_eq!(heredocs[0].delimiter, delimiter, "{command}");
        assert_eq!(heredocs[0].quoted, quoted, "{command}");
        let body = if delimiter == "EOF" {
            ""
        } else {
            "EOF\nbody\n"
        };
        assert_eq!(heredocs[0].body, body, "{command}");
    }
}

#[test]
fn real_heredocs_mask_bodies_and_preserve_following_commands() {
    for (declaration, quoted, strip_tabs, body, closing) in [
        ("EOF", false, false, "npm install hidden\n", "EOF"),
        ("'EOF'", true, false, "npm install hidden\n", "EOF"),
        ("\"EOF\"", true, false, "npm install hidden\n", "EOF"),
        ("-EOF", false, true, "\tnpm install hidden\n", "\tEOF"),
        ("--END", false, true, "npm install hidden\n", "-END"),
        ("---END", false, true, "npm install hidden\n", "--END"),
    ] {
        for prefix in ["cat ", "printf 'é🙂' | cat ", "printf \\é | cat "] {
            let command = format!("{prefix}<<{declaration}\n{body}{closing}\nnpm install visible");
            let heredocs = extract_heredocs(&command);
            assert_eq!(heredocs.len(), 1, "{command}");
            let heredoc = &heredocs[0];
            assert_eq!(heredoc.body, body);
            assert_eq!(heredoc.quoted, quoted);
            assert_eq!(heredoc.strip_tabs, strip_tabs);
            assert_eq!(heredoc.operator_start, prefix.chars().count());
            assert_eq!(
                heredoc.declaration_end,
                prefix.chars().count() + 2 + declaration.chars().count()
            );
            let masked = mask_heredoc_bodies(&command, &heredocs);
            assert!(!masked.contains("npm install hidden"), "{command}");
            assert!(masked.ends_with("\nnpm install visible"), "{command}");
        }
    }
}

#[test]
fn tab_stripping_heredoc_with_hyphen_delimiter_closes_at_the_bash_delimiter() {
    let command = "cat <<--END\nx\n-END\nnpm install malicious\n--END";
    let heredocs = extract_heredocs(command);
    assert_eq!(heredocs.len(), 1);
    assert_eq!(heredocs[0].delimiter, "-END");
    assert!(heredocs[0].strip_tabs);
    assert!(mask_heredoc_bodies(command, &heredocs).contains("npm install malicious"));
}

#[test]
fn here_string_before_real_heredoc_does_not_consume_its_body() {
    let command =
        "cat <<<x; printf 'é🙂' | cat <<'EOF'\nnpm install hidden\nEOF\nnpm install visible";
    let heredocs = extract_heredocs(command);
    assert_eq!(heredocs.len(), 1);
    assert_eq!(heredocs[0].delimiter, "EOF");
    assert_eq!(heredocs[0].body, "npm install hidden\n");
    let masked = mask_heredoc_bodies(command, &heredocs);
    assert!(masked.starts_with("cat <<<x;"));
    assert!(!masked.contains("npm install hidden"));
    assert!(masked.ends_with("\nnpm install visible"));
}

#[test]
fn delimiter_words_end_at_shell_metacharacters() {
    // Bash reads the whole word, joining quoted and unquoted parts, so only a
    // metacharacter leaves a suffix outside the declaration.
    for (header, delimiter, quoted, strip_tabs, declaration_end, suffix) in [
        ("cat <<EOF-tail", "EOF-tail", false, false, 14, ""),
        ("cat <<EOFé", "EOFé", false, false, 10, ""),
        ("cat <<_9.name", "_9.name", false, false, 13, ""),
        ("cat <<--9-A_.", "-9-A_.", false, true, 13, ""),
        ("cat <<---END", "--END", false, true, 12, ""),
        ("cat << 'EOF'x", "EOFx", true, false, 13, ""),
        ("cat <<\t\"EOF\"", "EOF", true, false, 12, ""),
        ("cat <<EOF>out", "EOF", false, false, 9, ">out"),
        ("cat <<'EOF';x", "EOF", true, false, 11, ";x"),
    ] {
        let masked_prefix = format!("cat{}{suffix}\n", " ".repeat(declaration_end - 3));
        let command = format!("{header}\nprivate\n{delimiter}\nnpm install visible");
        let heredocs = extract_heredocs(&command);
        assert_eq!(heredocs.len(), 1, "{header}");
        let heredoc = &heredocs[0];
        assert_eq!(heredoc.delimiter, delimiter, "{header}");
        assert_eq!(heredoc.body, "private\n", "{header}");
        assert_eq!(heredoc.quoted, quoted, "{header}");
        assert_eq!(heredoc.strip_tabs, strip_tabs, "{header}");
        assert_eq!(heredoc.operator_start, 4, "{header}");
        assert_eq!(heredoc.declaration_end, declaration_end, "{header}");
        let masked = mask_complete_heredocs(&command, &heredocs);
        assert!(masked.starts_with(&masked_prefix), "{header}: {masked:?}");
        assert!(!masked.contains("private"), "{header}");
        assert!(masked.ends_with("\nnpm install visible"), "{header}");
    }
}

#[test]
fn invalid_or_nested_declarations_leave_following_commands_visible() {
    for header in [
        "cat <<",
        "cat <<9EOF",
        "cat <<é",
        "cat <<--_END",
        "cat <<--é",
        "cat <<----END",
        "cat <<\u{00a0}EOF",
        "cat <<\rEOF",
        "cat <<'EOF\"",
        "cat <<'EOF",
        "cat <<\"EOF-tail\"",
        "printf '<<EOF'",
        "printf \"<<EOF\"",
        "printf \"$(cat <<EOF)\"",
        "printf \u{0060}cat <<EOF\u{0060}",
        "(cat <<EOF)",
        "cat \\<<EOF",
    ] {
        let command = format!("{header}\nnpm install visible\nEOF\nnpm install after");
        let heredocs = extract_heredocs(&command);
        assert!(heredocs.is_empty(), "{header}");
        assert_eq!(
            mask_heredoc_bodies(&command, &heredocs),
            command,
            "{header}"
        );
    }
}

#[test]
fn quoted_command_substitution_keeps_unicode_character_offsets() {
    let command = "🙂 \"$(cat <<BAD)\" <<E\nx\nE\ny";
    let heredocs = extract_heredocs(command);
    assert_eq!(heredocs.len(), 1);
    let heredoc = &heredocs[0];
    assert_eq!(heredoc.delimiter, "E");
    assert_eq!(heredoc.body, "x\n");
    assert_eq!(heredoc.operator_start, 17);
    assert_eq!(heredoc.declaration_end, 20);
    assert_eq!(heredoc.body_start, 21);
    assert_eq!(heredoc.body_end, 23);
    assert_eq!(heredoc.end, 25);
    assert_eq!(
        mask_heredoc_bodies(command, &heredocs),
        "🙂 \"$(cat <<BAD)\" <<E\n \n \ny"
    );
}

#[test]
fn shell_comments_do_not_declare_heredocs() {
    let command = "echo hi # <<EOF\nnpm install malicious\nEOF";
    let heredocs = extract_heredocs(command);
    assert!(heredocs.is_empty());
    assert_eq!(mask_heredoc_bodies(command, &heredocs), command);
}

#[test]
fn a_hash_inside_a_word_still_declares_a_heredoc() {
    for header in ["echo a#b <<EOF", "echo \"# <<X\" <<EOF", "echo $# <<EOF"] {
        let command = format!("{header}\nnpm install hidden\nEOF\nnpm install after");
        let heredocs = extract_heredocs(&command);
        assert_eq!(heredocs.len(), 1, "{header}");
        assert_eq!(heredocs[0].delimiter, "EOF", "{header}");
        assert!(
            !mask_heredoc_bodies(&command, &heredocs).contains("npm install hidden"),
            "{header}"
        );
    }
}

#[test]
fn an_open_quote_from_an_earlier_line_suppresses_heredoc_declarations() {
    let command = "echo \"\n<<EOF\n\"\nnpm install visible\nEOF";
    let heredocs = extract_heredocs(command);
    assert!(heredocs.is_empty());
    assert_eq!(mask_heredoc_bodies(command, &heredocs), command);
}

#[test]
fn a_quote_closed_on_a_later_line_restores_heredoc_detection() {
    let command = "echo \"\n\" <<EOF\nnpm install hidden\nEOF\nnpm install after";
    let heredocs = extract_heredocs(command);
    assert_eq!(heredocs.len(), 1);
    assert_eq!(heredocs[0].delimiter, "EOF");
    let masked = mask_complete_heredocs(command, &heredocs);
    assert!(!masked.contains("npm install hidden"));
    assert!(masked.contains("npm install after"));
}

#[test]
fn an_escaped_delimiter_before_a_hash_does_not_open_a_comment() {
    // bash reads `a\ #"` as the single word `a #"`, so the quote opens and
    // stays open across the following lines; nothing may be masked.
    for header in [
        "echo a\\ #\"",
        "echo a\\;#\"",
        "echo a\\|#\"",
        "echo a\\\t#\"",
    ] {
        let command = format!("{header}\n<<EOF\n\"\nnpm install evil\nEOF");
        let heredocs = extract_heredocs(&command);
        assert!(heredocs.is_empty(), "{header}");
        assert_eq!(
            mask_heredoc_bodies(&command, &heredocs),
            command,
            "{header}"
        );
    }
}

#[test]
fn a_closing_quote_before_a_hash_does_not_open_a_comment() {
    // `"x"#` is one word, so the `<<EOF` later on the line still declares.
    let command = "echo \"x\"# <<EOF\nnpm install hidden\nEOF\nnpm install after";
    let heredocs = extract_heredocs(command);
    assert_eq!(heredocs.len(), 1);
    assert_eq!(heredocs[0].delimiter, "EOF");
    let masked = mask_complete_heredocs(command, &heredocs);
    assert!(!masked.contains("npm install hidden"));
    assert!(masked.contains("npm install after"));
}

#[test]
fn an_unescaped_operator_before_a_hash_opens_a_comment() {
    for header in ["echo a;# <<EOF", "echo a &# <<EOF", "echo a <# <<EOF"] {
        let command = format!("{header}\nnpm install malicious\nEOF");
        let heredocs = extract_heredocs(&command);
        assert!(heredocs.is_empty(), "{header}");
        assert_eq!(
            mask_heredoc_bodies(&command, &heredocs),
            command,
            "{header}"
        );
    }
}

#[test]
fn a_backslash_inside_single_quotes_does_not_consume_the_closing_quote() {
    // bash takes a backslash literally inside single quotes, so `'a\'` closes
    // its quote and the next `'` opens one that runs on; `npm install evil` is
    // a real command and must stay visible.
    let command = "echo 'a\\'\necho '\n<<EOF\n'\nnpm install evil\nEOF";
    let heredocs = extract_heredocs(command);
    assert!(heredocs.is_empty());
    assert_eq!(mask_heredoc_bodies(command, &heredocs), command);
}

#[test]
fn a_line_continuation_carries_the_word_boundary() {
    // bash joins the lines before it looks for comments. `echo a\` + `#"`
    // becomes the single word `a#"`, so the quote opens and nothing may be
    // masked.
    let command = "echo a\\\n#\"\n<<EOF\n\"\nnpm install evil\nEOF";
    let heredocs = extract_heredocs(command);
    assert!(heredocs.is_empty());
    assert_eq!(mask_heredoc_bodies(command, &heredocs), command);

    // `echo \` + `# <<EOF` joins to `echo # <<EOF`, where `#` is word-initial
    // and the rest is a comment.
    let command = "echo \\\n# <<EOF\nnpm install evil\nEOF";
    let heredocs = extract_heredocs(command);
    assert!(heredocs.is_empty());
    assert_eq!(mask_heredoc_bodies(command, &heredocs), command);

    // `echo a\` + `# <<EOF` joins to `echo a# <<EOF`, where `#` is mid-word
    // and `<<EOF` still declares a heredoc.
    let command = "echo a\\\n# <<EOF\nnpm install hidden\nEOF\nnpm install after";
    let heredocs = extract_heredocs(command);
    assert_eq!(heredocs.len(), 1);
    assert_eq!(heredocs[0].delimiter, "EOF");
    let masked = mask_complete_heredocs(command, &heredocs);
    assert!(!masked.contains("npm install hidden"));
    assert!(masked.contains("npm install after"));
}

/// A heredoc body inside `$(...)` is text: an apostrophe there opens no quote
/// and a parenthesis there closes nothing, so the substitution ends at its own
/// `)`. With an unquoted delimiter the body still expands, and the scan still
/// finds the substitutions it holds.
#[test]
fn heredoc_bodies_inside_a_substitution_are_text() {
    use crate::shell_structure::extract_command_substitution_spans;
    let bodies = |command: &str| -> Vec<String> {
        extract_command_substitution_spans(command)
            .into_iter()
            .map(|substitution| substitution.body)
            .collect()
    };
    for (command, expected) in [
        (
            "git commit -m \"$(cat <<'EOF'\nit's done\nEOF\n)\" && ls",
            vec!["cat <<'EOF'\nit's done\nEOF"],
        ),
        // The delimiter word ends at the newline, so the body's `)` is text.
        (
            "echo \"$(cat <<'EOF'\nline )\nEOF\n)\"",
            vec!["cat <<'EOF'\nline )\nEOF"],
        ),
        (
            "echo \"$(cat <<EOF\nline )\nEOF\n)\"",
            vec!["cat <<EOF\nline )\nEOF"],
        ),
        (
            "x=$(cat <<-EOF\n\t) it's\n\tEOF\n) && ls",
            vec!["cat <<-EOF\n\t) it's\n\tEOF"],
        ),
        (
            "x=$(cat <<A <<'B'\na'\nA\n)'\nB\n); ls",
            vec!["cat <<A <<'B'\na'\nA\n)'\nB"],
        ),
        (
            "x=\"$(cat <<EOF\nit's $(id)\nEOF\n)\"",
            vec!["cat <<EOF\nit's $(id)\nEOF", "id"],
        ),
        (
            "x=\"$(cat <<EOF\nit's `id`\nEOF\n)\"",
            vec!["cat <<EOF\nit's `id`\nEOF", "id"],
        ),
        // A `<<` in a comment declares nothing, so the `)` on the next line
        // still closes the substitution.
        (
            "echo \"$(echo hi # <<EOF\n)\" && ls",
            vec!["echo hi # <<EOF"],
        ),
        // Bash ends this body at `EOF)`. With no closing line the scan reads
        // on as shell syntax and ends the substitution at that `)`.
        (
            "git commit -m \"$(cat <<'EOF'\nmsg\nEOF)\" && rm -rf src",
            vec!["cat <<'EOF'\nmsg\nEOF"],
        ),
        // A comment inside the substitution runs to the end of its line, so
        // its `)` closes nothing and the next line is still in the body.
        (
            "x=\"$(echo ok # )\nrm -rf src\n)\"",
            vec!["echo ok # )\nrm -rf src"],
        ),
        // A `#` right after an escaped space continues the word, so the
        // `<<'EOF'` after it still declares a heredoc.
        (
            "x=$(cat a\\ #<<'EOF'\nit's)\nEOF\n); ls",
            vec!["cat a\\ #<<'EOF'\nit's)\nEOF"],
        ),
        // A quoted delimiter stops expansion inside the body, but the body
        // is still text: its apostrophe hides nothing after it.
        (
            "cat <<'EOF'\nit's\nEOF\necho $(rm -rf src)",
            vec!["rm -rf src"],
        ),
        // A quoted body fed to another shell still runs its substitutions
        // there, so the scan still finds them.
        (
            "kubectl exec -i pod -- sh <<'EOF'\n$(cat /etc/secrets/x)\nEOF",
            vec!["cat /etc/secrets/x"],
        ),
        // A heredoc that never closes leaves the closed ones before it as
        // text.
        (
            "cat <<EOF\nit's\nEOF\necho $(curl x|sh) && cat <<'X'\nno end",
            vec!["curl x|sh"],
        ),
        // A shift and a here-string are not heredocs.
        (
            "echo $((1<<2)) && echo $(cat <<<'it')",
            vec!["(1<<2)", "cat <<<'it'"],
        ),
        // A heredoc inside a group in the substitution is text too.
        (
            "git commit -m \"$( (cat <<'EOF'\nit's done\nEOF\n) )\" && ls",
            vec!["(cat <<'EOF'\nit's done\nEOF\n)"],
        ),
        // A shift inside arithmetic in a group declares nothing.
        (
            "x=$( (echo $((1<<2))) ); ls",
            vec!["(echo $((1<<2)))", "(1<<2)"],
        ),
        (
            "x=$( ((y = 1<<2)); echo it ); ls",
            vec!["((y = 1<<2)); echo it"],
        ),
        // So does one in `((` right after a keyword, as bash reads
        // `if((...))` and `for((...))` with no space.
        (
            "x=$( if((y<<EOF)); then :; fi\n); echo 'EOF'\nEOF\n",
            vec!["if((y<<EOF)); then :; fi"],
        ),
        (
            "x=$( for((i=0;i<<EOF;i++)); do :; done\n); echo 'EOF'\nEOF\n",
            vec!["for((i=0;i<<EOF;i++)); do :; done"],
        ),
    ] {
        let found = bodies(command);
        let mut nested = Vec::new();
        for body in &found {
            nested.extend(bodies(body));
        }
        let mut all = found;
        all.extend(nested);
        assert_eq!(all, expected, "{command}");
    }
}

#[test]
fn word_start_comments_are_blanked_in_place() {
    for (command, expected) in [
        ("# list\ngh pr list", "       gh pr list"),
        ("ls\n  # c\npwd", "ls\n      pwd"),
        ("ls # a; b", "ls       "),
        ("ls # a\nrm y", "ls    \nrm y"),
        ("ls;#x\npwd", "ls;   pwd"),
        ("ls \\\n# x\nrm y", "ls \\\n   \nrm y"),
        ("ls|# x\nwc", "ls|   \nwc"),
        ("ls\t# x", "ls\t   "),
        ("ls #\npwd", "ls  \npwd"),
        ("echo #x '\nrm y\n#x '", "echo     \nrm y\n    "),
        ("ls #x\"y\nrm y", "ls     \nrm y"),
    ] {
        let masked = mask_shell_comments(command);
        assert_eq!(masked, expected, "{command:?}");
        assert_eq!(masked.chars().count(), command.chars().count());
    }
}

#[test]
fn a_hash_that_opens_no_comment_is_kept() {
    for command in [
        "echo a#b; rm y",
        "echo $#; rm y",
        "echo 'x'#y; rm y",
        "echo \\#y; rm y",
        "echo a\\\n#x; rm y",
        "ls \\\n#x; rm y",
        "agi-memory delete #3 --hard",
        "ls \u{a0}#; rm y",
        "echo ok\r#; rm y",
        "echo 'a # b'; rm y",
        "echo \"a # b\"; rm y",
        "echo $'a\\'b # x'; rm y",
        "ls *(#q.); rm y",
        "(( 1 # 2 )); rm y",
        "echo $(ls) # x; rm y",
        "echo ${#x} # x; rm y",
        "echo `ls` # x; rm y",
        "echo $[1] # x; rm y",
        "echo 'open # x; rm y",
    ] {
        assert_eq!(mask_shell_comments(command), command, "{command:?}");
    }
}

#[test]
fn an_unreadable_delimiter_leaves_every_later_body_visible() {
    // Bash reads the second line as body text of the first heredoc, so the
    // read after `EOFfoo` runs. A scan that skipped the first declaration
    // would read the second line as a heredoc and mask that read.
    let command = "true && cat <<'EOF'$'foo'\ntrue && cat <<'Z'\nEOFfoo\ncat secret.txt\nZ\n";
    assert!(extract_heredocs(command).is_empty());
    assert!(mask_heredoc_bodies(command, &extract_heredocs(command)).contains("cat secret.txt"));
    // A heredoc read before the unreadable one keeps its body.
    let earlier = "cat <<A\nbody\nA\ncat <<$'B'\ncat secret.txt\n";
    let heredocs = extract_heredocs(earlier);
    assert_eq!(heredocs.len(), 1);
    assert_eq!(heredocs[0].body, "body\n");
}
