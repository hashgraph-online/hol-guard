//! `.env` inside a dotted name, such as `jinja2.Environment` or
//! `message.envelope`, names no `.env` file.

/// Whether lowered `text` mentions `.env` other than as the middle of a
/// dotted name. A `.env` file's name starts with that dot, so `.env` right
/// after a name character and right before a letter is a member or module
/// such as `jinja2.environment`, not a file. `.environ` still counts:
/// `posix.environ` and `os.environb` read the process environment.
pub(super) fn env_file_mention(text: &str) -> bool {
    text.match_indices(".env").any(|(start, needle)| {
        let after = &text[start + needle.len()..];
        let member = text[..start]
            .chars()
            .next_back()
            .is_some_and(|character| character.is_ascii_alphanumeric() || character == '_')
            && after
                .chars()
                .next()
                .is_some_and(|character| character.is_ascii_alphabetic());
        let environ = after.starts_with("iron") && !after.starts_with("ironment");
        !member || environ
    })
}

#[cfg(test)]
mod tests {
    use super::env_file_mention;

    #[test]
    fn a_dotted_member_that_starts_with_env_names_no_file() {
        for text in [
            "python3 -c \"import jinja2; print(jinja2.environment())\"",
            "from jinja2.environment import template",
            "print(cfg.environment)",
            "msg.envelope.sender",
        ] {
            assert!(!env_file_mention(text), "{text}");
        }
    }

    #[test]
    fn env_files_and_environment_reads_still_count() {
        for text in [
            "cat .env",
            "cat app/.env.local",
            "cat prod.env",
            "cat config.env.example",
            "source .envrc",
            "ls .envs/.production",
            "python3 -c \"import posix; print(posix.environ)\"",
            "python3 -c \"import os; print(os.environb)\"",
            "node -e \"console.log(import.meta.env.secret)\"",
            "cat ./.environment",
            "print(cfg.environment); cat .env",
        ] {
            assert!(env_file_mention(text), "{text}");
        }
    }
}
