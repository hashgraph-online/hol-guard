use super::quote::{quoted_leading_assignment, shell_quote};
use super::{lex, plain_words};

fn rejoined(command: &str) -> Option<String> {
    plain_words(&lex(command).unwrap().0)
}

/// The lexer drops quotes, so `CI='a|b'` (an assignment) and `'CI=a|b'` (a
/// command name) arrive as the same word. Neither quoting rebuilds both, so a
/// leading assignment-shaped word that needs quotes is not rejoined at all.
#[test]
fn a_leading_assignment_that_needs_quotes_is_not_rejoined() {
    assert_eq!(rejoined("CI='a|b' npm test"), None);
    assert_eq!(rejoined("'CI=a|b' npm test"), None);
    assert_eq!(rejoined("CI='a b' npm test"), None);
    assert_eq!(rejoined("A=1 CI='a b' npm test"), None);
    assert!(quoted_leading_assignment(["CI=a|b", "npm"].into_iter()));
}

/// A plain leading assignment, or one past the command name, rejoins as
/// before: after the name every word is an argument either way.
#[test]
fn other_words_still_rejoin() {
    assert_eq!(rejoined("CI=1 npm test").as_deref(), Some("CI=1 npm test"));
    assert_eq!(
        rejoined("vitest run -t 'loads|saves'").as_deref(),
        if cfg!(windows) {
            None
        } else {
            Some("vitest run -t 'loads|saves'")
        }
    );
    assert_eq!(rejoined("make 'X=a b'").as_deref(), Some("make 'X=a b'"));
    assert_eq!(shell_quote("CI=a|b"), "'CI=a|b'");
}

fn exact(command: &str) -> bool {
    lex(command).unwrap().1
}

/// `'CI=1' npm` runs a command named `CI=1`, yet lexes to the same word as
/// the assignment `CI=1`, so a leading word whose name part was quoted or
/// escaped makes the reading inexact. A quoted value, or a word after the
/// command name, keeps it exact.
#[test]
fn a_quoted_leading_assignment_name_is_inexact() {
    assert!(!exact("'CI=1' npm test"));
    assert!(!exact("\"CI\"=1 npm test"));
    assert!(!exact("git status && 'CI=1' npm test"));
    assert!(!exact("A=1 'CI=1' npm test"));
    assert!(exact("CI=1 npm test"));
    assert!(exact("CI='1' npm test"));
    assert!(exact("npm test 'CI=1'"));
    assert!(exact("make 'X=a b'"));
}
