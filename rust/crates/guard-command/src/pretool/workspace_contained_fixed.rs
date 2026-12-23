//! What a command leaves as the sandbox launcher sets it.
//!
//! The reach check reads some words by what the launcher put behind them. That
//! reading holds only while nothing in the command changes it first.

/// The settings no part of the command rebinds.
#[derive(Clone, Copy)]
pub(super) struct Fixed {
    /// `TMPDIR`, so each `$TMPDIR` the shell expands is the launcher's own.
    pub temp: bool,
    /// `HOME`, so `~` is the private home seeded with the safety guide.
    pub home: bool,
    /// `RIPGREP_CONFIG_PATH`, so `rg` reads only the options it is given. The
    /// sandbox environment is an allow-list without that name, so a config
    /// file the session exports never reaches a contained `rg`; one the
    /// command exports itself does. A script the command sources could export
    /// one too, but it could as well open any file itself: the sandbox bounds
    /// what a script reaches, not this check.
    pub search: bool,
}

impl Fixed {
    pub(super) fn of(text: &str) -> Self {
        // A shell joins `RIPGREP_"CONFIG"_PATH` back into one name, and a name
        // broken over two lines by a backslash.
        let continued = without_continuations(text).unwrap_or_else(|| text.replace("\\\n", ""));
        let joined = continued.replace(['"', '\'', '\\'], "").to_ascii_uppercase();
        Self {
            temp: !super::rebinds_private_temp(text),
            home: !text.contains("HOME"),
            search: !joined.contains("RIPGREP"),
        }
    }
}

/// Remove line continuations in a simple quoted command, not literal
/// backslash-newlines in single quotes. For syntax this small scan does not
/// account for, retain the original conservative possible-name check.
fn without_continuations(text: &str) -> Option<String> {
    let mut chars = text.chars();
    let mut quote = None;
    let mut result = String::with_capacity(text.len());
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some('\''), '\'') => quote = None,
            (Some('\''), _) => {}
            (Some('"'), '"') => quote = None,
            (None, '\'' | '"') => quote = Some(c),
            (_, '$' | '`' | '#') => return None,
            (None, '<' | '>' | '(' | ')') => return None,
            (_, '\\') => {
                if chars.next() != Some('\n') {
                    return None;
                }
                continue;
            }
            _ => {}
        }
        result.push(c);
    }
    quote.is_none().then_some(result)
}

#[cfg(test)]
mod tests {
    use super::Fixed;

    #[test]
    fn a_command_that_names_the_ripgrep_config_does_not_leave_it_fixed() {
        for text in [
            "rg -n url . -g '!**/.git/**'",
            "python3 -m json.tool data.json >/dev/null && rg -n url .",
            "rg -F -U 'RIP\\\nGREP' . -g '!**/.git/**'",
        ] {
            assert!(Fixed::of(text).search, "{text}");
        }
        for text in [
            "export RIPGREP_CONFIG_PATH=rc; rg -n url .",
            "RIPGREP_CONFIG_PATH=rc rg -n url .",
            "export RIPGREP_\"CONFIG\"_PATH=rc && rg -n url .",
            "export RIP\\GREP_CONFIG_PATH=rc && rg -n url .",
            "export RIP\\\nGREP_CONFIG_PATH=rc && rg -n url .",
            "export ripgrep_config_path=rc && rg -n url .",
            "export \"RIP\\\nGREP_CONFIG_PATH\"=rc && rg -n url .",
            "export RIP\\\nGREP_CONFIG_PATH=rc; rg -F -U 'RIP\\\nGREP' .",
            "rg -F -U 'RIP\\\nGREP' .; export RIPGREP_CONFIG_PATH=rc",
            "echo $(printf x); export RIP\\\nGREP_CONFIG_PATH=rc; rg x .",
        ] {
            assert!(!Fixed::of(text).search, "{text}");
        }
    }
}
