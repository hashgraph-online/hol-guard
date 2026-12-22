//! The subshells and function definitions of a command text. A move inside a
//! subshell ends with it, and a function body runs where it is called.

/// The unquoted brackets of a command text.
pub(super) struct Groups {
    /// Each `(` as `true` and `)` as `false`, with its character offset.
    events: Vec<(usize, bool)>,
    next: usize,
    /// Whether the text defines a shell function.
    pub(super) defines_function: bool,
}

impl Groups {
    pub(super) fn read(text: &str) -> Self {
        let chars: Vec<char> = text.chars().collect();
        let mut events = Vec::new();
        let (mut quote, mut escaped) = (None, false);
        let mut defines_function = false;
        for (at, &c) in chars.iter().enumerate() {
            if escaped {
                escaped = false;
            } else if c == '\\' && quote != Some('\'') {
                escaped = true;
            } else if let Some(open) = quote {
                if c == open {
                    quote = None;
                }
            } else if c == '\'' || c == '"' {
                quote = Some(c);
            } else if c == '(' || c == ')' {
                events.push((at, c == '('));
                defines_function |= c == '(' && names_a_function(&chars, at);
            }
        }
        defines_function |= text
            .split([';', '\n', '&', '|', '{', '('])
            .any(|command| command.split_whitespace().next() == Some("function"));
        Self {
            events,
            next: 0,
            defines_function,
        }
    }

    /// The brackets before `offset` that were not handed out yet.
    pub(super) fn before(&mut self, offset: usize) -> impl Iterator<Item = bool> + '_ {
        let from = self.next;
        while self
            .events
            .get(self.next)
            .is_some_and(|(at, _)| *at < offset)
        {
            self.next += 1;
        }
        self.events[from..self.next].iter().map(|(_, open)| *open)
    }
}

/// Whether the `(` at `at` is the `name()` of a function definition.
fn names_a_function(chars: &[char], at: usize) -> bool {
    let empty = chars[at + 1..].iter().find(|c| !matches!(c, ' ' | '\t')) == Some(&')');
    let named = chars[..at]
        .iter()
        .rev()
        .find(|c| !matches!(c, ' ' | '\t'))
        .is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | ':' | '.'));
    empty && named
}
