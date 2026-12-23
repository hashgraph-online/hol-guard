//! A loop that reads each file it walks through `< "$f"`, on its own or
//! inside a substitution, reaches a review card. The projection refuses every
//! computed redirect target, so the loop blocked with no approval to give
//! once its pattern matched more names than the unroller writes out.
use super::parameter_input::without_bound_parameter_input as unread;
use super::tests::{controls, decision, github};

const FAILED: &str = "native_command_extension_evaluation_failed";

#[test]
fn a_loop_that_reads_each_file_through_an_input_redirect_reaches_review() {
    let controls = controls(github("enabled", None), false);
    for command in [
        r#"for f in docs/*.md; do wc -l < "$f"; done"#,
        r#"for f in docs/*.md; do wc -l < $f; done"#,
        r#"for f in docs/*.md; do wc -l < "${f}"; done"#,
        r#"for f in docs/*.md; do wc -l <"$f"; done"#,
        r#"for f in notes-*.txt; do head -3 < "$f"; done"#,
        r#"for f in docs/*.md; do grep -c TODO < "$f"; done"#,
        r#"for f in docs/*.md; do while read -r line; do :; done < "$f"; done"#,
        r#"for f in docs/*.md; do echo "$f $(wc -l < "$f")"; done"#,
        r#"for f in docs/*.md; do n=$(wc -l < "$f"); echo "$f $n"; done"#,
        r#"for f in docs/*.md; do echo "$(cat < "$f" | wc -l)"; done"#,
        r#"for f in docs/*.md; do x=$(head -1 <"$f"); echo "$x"; done"#,
        r#"f=README.md; echo "$(grep -c x < "$f")""#,
        r#"for f in notes-*.txt; do wc -l<"$f"; done"#,
        r#"for f in notes-*.txt; do echo "$f $(wc -l<"$f")"; done"#,
    ] {
        let (action, code) = decision(&controls, command);
        assert_ne!(code, FAILED, "{command}");
        assert_ne!(action, "block", "{command}: {code}");
    }
}

#[test]
fn an_interpreter_or_a_write_behind_the_redirect_keeps_its_block() {
    let controls = controls(github("enabled", None), false);
    for command in [
        r#"for f in docs/*.md; do bash < "$f"; done"#,
        r#"for f in docs/*.md; do echo "$(sh <"$f")"; done"#,
        r#"for f in docs/*.md; do wc -l > "$f"; done"#,
        r#"for f in docs/*.md; do echo "$(wc -l < "$f" > out.txt)"; done"#,
        r#"for f in docs/*.md; do echo "$(wc -l < "$f$g")"; done"#,
        r#"echo ' FILE='; while read id; do gh pr view $id; done < $FILE"#,
        r#"printf '%s\n' " FILE="; while read id; do gh pr view "$id"; done < "$FILE""#,
        r#"while read id; do gh pr view $id; done < $FILE; FILE=x"#,
    ] {
        assert_eq!(decision(&controls, command).1, FAILED, "{command}");
    }
}

#[test]
fn only_an_input_redirect_from_a_bound_parameter_is_removed() {
    for (text, read) in [
        (
            r#"for f in a; do wc -l < "$f"; done"#,
            "for f in a; do wc -l ; done",
        ),
        (
            r#"for f in a; do n=$(wc -l <"$f"); done"#,
            "for f in a; do n=$(wc -l ); done",
        ),
        (
            r#"for f in a; do wc -l < ${f}|sort; done"#,
            "for f in a; do wc -l |sort; done",
        ),
        (r#"f=a.md; wc -l < "${f}""#, "f=a.md; wc -l "),
        (
            r#"while read -r f; do wc -l < $f; done"#,
            "while read -r f; do wc -l ; done",
        ),
        (
            r#"for f in a; do wc -l<"$f"; done"#,
            "for f in a; do wc -l; done",
        ),
        (
            r#"for f in a; do n=$(wc -l<$f); done"#,
            "for f in a; do n=$(wc -l); done",
        ),
        (
            r#"for f in a; do while read -r l; do :; done<"$f"; done"#,
            "for f in a; do while read -r l; do :; done; done",
        ),
        (r#"x=1 f=a.md; wc -l < "$f""#, "x=1 f=a.md; wc -l "),
        (
            r#"if true; then f=a.md; fi; wc -l < "$f""#,
            "if true; then f=a.md; fi; wc -l ",
        ),
    ] {
        assert_eq!(unread(text).as_deref(), Some(read), "{text}");
    }
    for text in [
        r#"while read id; do gh pr view $id; done < $FILE"#,
        r#"for f in a; do wc -l < "$g"; done"#,
        r#"for f in a; do wc -l < "$f$g"; done"#,
        r#"for f in a; do wc -l < "$f/$g"; done"#,
        r#"for f in a; do wc -l < "/dev/tcp/$f/80"; done"#,
        r#"for f in a; do wc -l < ${f%.ts}.md; done"#,
        r#"for f in a; do wc -l < src/$f*; done"#,
        r#"for f in a; do wc -l < src/$f$(id); done"#,
        r#"for f in a; do wc -l < ~/$f; done"#,
        r#"for f in a; do wc -l < "src/$f; done"#,
        r#"for f in a; do wc -l < src/a.ts; done"#,
        r#"for f in a; do wc -l < '$f'; done"#,
        r#"for f in a; do wc -l < "$f; done"#,
        r#"for f in a; do wc -l < "${f"; done"#,
        r#"for f in a; do wc -l << "$f"; done"#,
        r#"for f in a; do wc -l <<< "$f"; done"#,
        r#"for f in a; do wc -l <> "$f"; done"#,
        r#"for f in a; do wc -l 0< "$f"; done"#,
        r#"for f in a; do wc -l <&3; done"#,
        r#"for f in a; do wc -l > "$f"; done"#,
        r#"for f in a; do diff <(sort "$f") b; done"#,
        r#"for f in a; do wc -l 10<"$f"; done"#,
        r#"for f in a; do wc -l {fd}<"$f"; done"#,
        r#"for f in a; do wc -l \<"$f"; done"#,
        r#"for f in a; do cat 2>&1<"$f"; done"#,
        r#"echo ' FILE='; wc -l < $FILE"#,
        r#"echo " FILE="; wc -l < "$FILE""#,
        r#"echo "$(echo " FILE=")"; wc -l < $FILE"#,
        r#"echo x \ FILE=; wc -l < $FILE"#,
        "# FILE=x\nwc -l < $FILE",
        r#"wc -l < $FILE; FILE=x"#,
        r#"for f in a; do cat <<EOF; wc -l < "$f"; done"#,
        r#"for f in a; do wc -l < "$f" `id`; done"#,
        r#"for f in a; do echo "é"; wc -l < "$f"; done"#,
        // A `<` inside quotes is text, not a redirect.
        r#"for f in a; do echo 'x<$f y'; done"#,
        r#"for f in a; do echo "x<$f y"; done"#,
        // Masked text never becomes a name.
        r#"read 'f'; wc -l < $xxx"#,
        r#"read "f"; wc -l < $xxx"#,
        // A binding written as another command's operand binds nothing.
        r#"echo f=1; wc -l < "$f""#,
        r#"echo x f=1; wc -l < "$f""#,
        r#"echo read f; wc -l < "$f""#,
        r#"printf %s for f in a; wc -l < "$f""#,
    ] {
        assert_eq!(unread(text), None, "{text}");
    }
}

#[test]
fn a_binding_the_redirect_cannot_see_or_a_comparison_keeps_the_text() {
    for text in [
        // A subshell or substitution binds only inside its own group.
        r#"(f=local); wc -l < "$f""#,
        r#"x=$(f=local); wc -l < "$f""#,
        r#"(read f); wc -l < "$f""#,
        // A prefix assignment sets the variable for that one command only.
        r#"f=local true; wc -l < "$f""#,
        r#"f=local g=x env; wc -l < "$f""#,
        // A newline ends the `read` command, so the next line binds nothing.
        "read id\nwc -l < \"$wc\"",
        // An option value names no variable.
        r#"read -p f x; wc -l < "$f""#,
        // Inside arithmetic or `[[`, `<` compares two values.
        r#"f=0; echo "$((1+1<$f))""#,
        r#"f=0; (( a < $f )) && echo y"#,
        r#"f=0; [[ a < $f ]] && echo y"#,
        r#"f=0; echo $[1<$f]"#,
    ] {
        assert_eq!(unread(text), None, "{text}");
    }
    // Bindings that do persist still clear the redirect.
    for (text, kept) in [
        (r#"f=a g=b; wc -l < "$f""#, r#"f=a g=b; wc -l "#),
        (r#"(f=a; wc -l < "$f")"#, r#"(f=a; wc -l )"#),
        (r#"read -r f x; wc -l < "$x""#, r#"read -r f x; wc -l "#),
    ] {
        assert_eq!(unread(text).as_deref(), Some(kept), "{text}");
    }
}

#[test]
fn a_pipeline_part_or_background_binding_ends_with_its_part() {
    for text in [
        // Bash runs each pipeline part, and a background command, in a subshell.
        r#"printf 'README.md\n' | read f; wc -l < "$f""#,
        r#"read f | true; wc -l < "$f""#,
        r#"f=a & wc -l < "$f""#,
        // `read -ar f` sets the array `r`; `f` is left unset.
        r#"read -ar f; wc -l < "$f""#,
        // `$[` still compares inside double quotes.
        r#"f=0; echo "$[1<$f]""#,
        // A substitution in a case subject runs in a subshell.
        r#"case $(f=local; printf x) in x) :;; esac; wc -l < "$f""#,
        // `&` backgrounds the whole `&&`/`||` list before it.
        r#"f=local && true & wc -l < "$f""#,
        r#"f=local || true & wc -l < "$f""#,
    ] {
        assert_eq!(unread(text), None, "{text}");
    }
    for (text, kept) in [
        // A loop inside a pipeline part reads its own binding.
        (
            r#"cat list | while read f; do wc -l < "$f"; done"#,
            r#"cat list | while read f; do wc -l ; done"#,
        ),
        // A case pattern's `)` closes no group.
        (
            r#"f=README.md; case x in x) wc -l < "$f";; esac"#,
            r#"f=README.md; case x in x) wc -l ;; esac"#,
        ),
        (
            r#"f=a; case x in (x|y) wc -l < "$f";; *) true;; esac"#,
            r#"f=a; case x in (x|y) wc -l ;; *) true;; esac"#,
        ),
        (
            r#"if read f; then wc -l < "$f"; fi"#,
            r#"if read f; then wc -l ; fi"#,
        ),
        (r#"{ read f; }; wc -l < "$f""#, r#"{ read f; }; wc -l "#),
        // `-a` names the array read sets.
        (r#"read -a f; wc -l < "$f""#, r#"read -a f; wc -l "#),
        (r#"read -ra f; wc -l < "$f""#, r#"read -ra f; wc -l "#),
        (r#"read -af; wc -l < "$f""#, r#"read -af; wc -l "#),
        // A list that runs in the foreground keeps its binding.
        (
            r#"f=a && true; true & wc -l < "$f""#,
            r#"f=a && true; true & wc -l "#,
        ),
        // Quoted text compares nothing.
        (
            r#"for f in a; do grep -F '$[' < "$f"; done"#,
            r#"for f in a; do grep -F '$[' ; done"#,
        ),
        (
            r#"for f in a; do grep '[[ x' < "$f"; done"#,
            r#"for f in a; do grep '[[ x' ; done"#,
        ),
        (
            r#"f=a; wc -l < "$f" # (( 1 < 2 ))"#,
            r#"f=a; wc -l  # (( 1 < 2 ))"#,
        ),
    ] {
        assert_eq!(unread(text).as_deref(), Some(kept), "{text}");
    }
}

#[test]
fn a_target_built_from_a_bound_name_is_the_same_read() {
    for (command, left) in [
        (
            "for f in a; do wc -l < src/$f; done",
            "for f in a; do wc -l ; done",
        ),
        (
            r#"for f in a; do wc -l < "src/$f"; done"#,
            "for f in a; do wc -l ; done",
        ),
        (
            r#"for f in a; do wc -l < src/"$f"; done"#,
            "for f in a; do wc -l ; done",
        ),
        (
            "for f in a; do wc -l < $f.bak; done",
            "for f in a; do wc -l ; done",
        ),
        (r#"d=src f=a; wc -l < "$d/${f}.ts""#, "d=src f=a; wc -l "),
    ] {
        assert_eq!(unread(command).as_deref(), Some(left), "{command}");
    }
}

#[test]
fn a_target_built_from_a_looked_up_name_reaches_review() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "for f in $(ls src); do wc -l < src/$f; done",
        r#"f=$(ls src | head -1); wc -l < "src/$f""#,
        "while read -r f; do wc -l < src/$f; done < list.txt",
    ] {
        let (action, code) = decision(&controls, command);
        assert_eq!(action, "review", "{command}: {code}");
    }
    // The file is the program these run.
    for command in [
        "for f in $(ls src); do bash < src/$f; done",
        "f=$(ls src | head -1); python3 - < src/$f",
        "for f in $(ls src); do sh < src/$f; done",
    ] {
        let (action, code) = decision(&controls, command);
        assert_eq!(action, "block", "{command}: {code}");
    }
}
