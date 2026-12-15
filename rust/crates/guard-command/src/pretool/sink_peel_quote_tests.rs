use super::{shell_quote, shlex_join};

/// A leading `NAME=value` word whose value needs quoting stays an assignment:
/// quoting the whole word would make the shell run it as a command name.
#[test]
fn an_assignment_keeps_its_name_outside_the_quotes() {
    assert_eq!(shell_quote("CI=a|b"), "CI='a|b'");
    assert_eq!(
        shell_quote("NODE_OPTIONS=--max old"),
        "NODE_OPTIONS='--max old'"
    );
    assert_eq!(
        shlex_join(["CI=a|b", "npm", "test"].into_iter()),
        "CI='a|b' npm test"
    );
}

/// Words that are not assignments quote as before.
#[test]
fn other_words_quote_whole() {
    assert_eq!(shell_quote("CI=plain"), "CI=plain");
    assert_eq!(shell_quote("EMPTY="), "EMPTY=");
    assert_eq!(shell_quote("1X=a|b"), "'1X=a|b'");
    assert_eq!(shell_quote("a|b"), "'a|b'");
    assert_eq!(shell_quote("--flag=a b"), "'--flag=a b'");
}
