//! Commands that ask the GitHub CLI or Git to print a login it holds.

/// Whether `text` holds such a command, with options anywhere a program takes
/// them. The text is read as words, so a command inside a substitution or a
/// quoted script counts too.
pub(super) fn reads_a_stored_login(text: &str) -> bool {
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
    // `-t` may sit in a cluster, as in `-at`.
    let shows = |word: &&str| {
        *word == "--show-token"
            || (word.starts_with('-') && !word.starts_with("--") && word.contains('t'))
    };
    let status = rest.iter().position(|word| *word == "status");
    *first == "auth"
        && (rest.contains(&"token")
            || rest.contains(&"git-credential")
            || status.is_some_and(|at| rest[at + 1..].iter().any(shows)))
}

/// `git … credential fill`, or `git … credential-<helper> … get`.
fn git_prints_it(rest: &[&str]) -> bool {
    rest.windows(2).any(|two| two == ["credential", "fill"])
        || rest
            .iter()
            .position(|word| word.starts_with("credential-"))
            .is_some_and(|at| rest[at + 1..].contains(&"get"))
}
