use super::read_quotes;

/// Single quotes start fresh inside a substitution, even one inside double
/// quotes, so the backtick between them is a character.
#[test]
fn a_backtick_in_single_quotes_inside_a_substitution_is_a_character() {
    for (text, read) in [
        (
            "test \"$(grep -c '^| `w' README.md)\" -eq 3",
            "test \"$(grep -c '^| xw' README.md)\" -eq 3",
        ),
        ("echo \"$(echo 'a`b')\"", "echo \"$(echo 'axb')\""),
        (
            "cat <(git show HEAD:README.md | sed -E 's/`a`/b/')",
            "cat <(git show HEAD:README.md | sed -E 's/xax/b/')",
        ),
        (
            "grep -F \"| \\`f\\` |\" notes.md",
            "grep -F \"| \\xf\\x |\" notes.md",
        ),
        ("echo $((1 + 2)) '`'", "echo $((1 + 2)) 'x'"),
        ("(( (1 + 2) * 3 )); echo '`'", "(( (1 + 2) * 3 )); echo 'x'"),
    ] {
        assert_eq!(read_quotes(text).as_deref(), Some(read), "{text}");
    }
}

/// An ANSI-C word becomes the single-quoted word it spells, so the screen
/// reads the program a spelled name runs, and never a hidden one.
#[test]
fn an_ansi_c_word_reads_as_the_word_it_spells() {
    for (text, read) in [
        (
            "test \"$(git show HEAD:README.md)\" = $'a'",
            "test \"$(git show HEAD:README.md)\" = 'a'",
        ),
        ("x=$'a'; echo \"$x\"", "x='a'; echo \"$x\""),
        ("$'\\x72m' -rf build", "'rm' -rf build"),
        ("echo \"$(echo $'a`b')\"", "echo \"$(echo 'axb')\""),
        ("echo $'\\x5b'", "echo '['"),
        // Inside double quotes `$'` is two plain characters.
        ("echo \"$'a\"", "echo \"$'a\""),
    ] {
        assert_eq!(read_quotes(text).as_deref(), Some(read), "{text}");
    }
}

/// Anything the reader cannot follow exactly keeps the caller's stricter
/// reading, and a backtick the shell runs is never rewritten.
#[test]
fn a_live_backtick_or_unfollowable_quoting_is_not_read() {
    for text in [
        "echo `id`",
        "echo \"`id`\"",
        "echo \"$(echo `id`)\"",
        "echo \"$(echo '`')\" `id`",
        "echo 'a",
        "echo \"$(echo a\"",
        "echo a)",
        "echo $(case x in a) echo '`';; esac)",
        "echo hi # it's `id`",
        "cat <<EOF\n`id`\nEOF",
        "echo $\"a\"",
        "echo $'a\\'b'",
        "echo $'a\\nb'",
        "echo $'\\x27'",
        "echo $(( '`id`' ))",
        "printf 1; (( '`id`' ))",
        "echo \"$(( '`id`' ))\"",
        "echo $(( $(echo '`') ))",
        "[[ 'a[`id`]' -eq 1 ]]",
        "let 'a[`id`]'",
        "declare -i x='a[`id`]'",
        "echo ${x:'a[`id`]'}",
        // A subscript expands a literal backtick wherever it is evaluated.
        "x='a[`id`]'; echo $((x))",
        "x='a[`id`]'; (( x ))",
        "test -v 'a[`id`]' && echo \"$(date)\"",
        "[ -v 'a[`id`]' ]",
        "printf -v 'a[`id`]' 1",
        "read 'a[`id`]' < f",
        "unset 'a[`id`]'",
        "a['b[`id`]']=1",
        "test -v a[\\`id\\`]",
        "test -v $'a[\\x60id\\x60]'",
        "echo $['a[`echo X`]']",
        "echo $[1]",
        // An ANSI-C escape can spell the `[` the raw text lacks.
        "x=$'a\\x5b`\"$CMD\"`\\x5d'; printf '%s\\n' \"$((x))\"",
        "x=$'a\\x5b\\x60id\\x60\\x5d'; echo $((x))",
        "x=$'a\\x5b''`id`'$'\\x5d'; echo $((x))",
        "x='`id`'$'\\x5b'; echo $((x))",
    ] {
        assert_eq!(read_quotes(text), None, "{text}");
    }
}

#[test]
fn only_a_literal_inline_node_operand_relaxes_template_backticks() {
    use super::read_inline_node_quotes;
    let text = "x=$(cat f); for p in a; do [ -f \"$p\" ] && node -e 'console.log(`${process.argv[1]}`)' \"$p\"; done";
    assert!(read_inline_node_quotes(text).is_some_and(|read| !read.contains('`')));
    for text in [
        "x=$(date) # don't\n echo `printf example`\n # it's",
        "x=$(date); printf '%s' $'\\\''; echo `printf example`",
        "x=$(date); echo \"$(echo '`')\" `printf example`",
        "x=$(date); echo 'a[`printf example`]'; node -e 'console.log(`x`)'",
        "x=$(date); echo node -e 'console.log(`x`)'",
        "x=$(date); echo \\; node -e 'console.log(`x`)'",
        "x=$(date); node -e 'console.log(`x`)'\"$x\"",
        "x=$(date); node -e 'console.log(`x`)'; echo $((n))",
        "x=$(date); node -e 'console.log(`x`)'; echo ${a[1]}",
    ] {
        assert_eq!(read_inline_node_quotes(text), None, "{text}");
    }
}
