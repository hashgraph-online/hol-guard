//! Commands that ask the GitHub CLI or Git to print a login it holds.

/// Whether `text` holds such a command, with options anywhere a program takes
/// them. The text is read as words, so a command inside a substitution or a
/// quoted script counts too.
pub(super) fn reads_a_stored_login(text: &str) -> bool {
    names_a_login_call(text) || runs_a_login_command(text)
}

/// Whether the call's words sit side by side once all punctuation is dropped,
/// as in an argument list, after a redirect or behind a backslash.
fn names_a_login_call(text: &str) -> bool {
    let words: Vec<&str> = text
        .split(|c: char| !(c.is_ascii_alphanumeric() || "_-".contains(c)))
        .filter(|word| !word.is_empty())
        .collect();
    words.windows(3).enumerate().any(|(at, three)| {
        matches!(
            three,
            ["gh", "auth", "token" | "git-credential"] | ["git", "credential", "fill"]
        ) || (three == ["gh", "auth", "status"] && words[at + 3..].iter().any(shows_token))
    })
}

/// A flag that prints the token; `-t` may sit in a cluster, as in `-at`.
fn shows_token(word: &&str) -> bool {
    *word == "--show-token"
        || (word.starts_with('-') && !word.starts_with("--") && word.contains('t'))
}

/// The same calls with options or a helper program between their words.
fn runs_a_login_command(text: &str) -> bool {
    text.replace("\\\n", " ")
        .split([';', '|', '&', '(', ')', '`', '\n'])
        .any(|command| {
            let words: Vec<&str> = command
                .split(|c: char| c.is_whitespace() || "\"'$<>{}".contains(c))
                .filter(|word| !word.is_empty())
                .collect();
            words.iter().enumerate().any(|(at, word)| {
                let rest = &words[at + 1..];
                match word.rsplit('/').next().unwrap_or(word) {
                    "gh" => gh_prints_it(rest),
                    "git" => git_prints_it(rest),
                    helper => helper.starts_with("git-credential") && rest.contains(&"get"),
                }
            })
        })
}

/// `gh auth … token`, `gh auth git-credential …`, or a status that shows it.
fn gh_prints_it(rest: &[&str]) -> bool {
    let [first, rest @ ..] = rest else {
        return false;
    };
    let status = rest.iter().position(|word| *word == "status");
    *first == "auth"
        && (rest.contains(&"token")
            || rest.contains(&"git-credential")
            || status.is_some_and(|at| rest[at + 1..].iter().any(shows_token)))
}

/// `git … credential fill`, or `git … credential-<helper> … get`.
fn git_prints_it(rest: &[&str]) -> bool {
    rest.windows(2).any(|two| two == ["credential", "fill"])
        || rest
            .iter()
            .position(|word| word.starts_with("credential-"))
            .is_some_and(|at| rest[at + 1..].contains(&"get"))
}
