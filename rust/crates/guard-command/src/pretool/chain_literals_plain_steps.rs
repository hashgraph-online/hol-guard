//! The statements of a command, for the names a builtin may set unseen.
//!
//! `printf -v "$N" '%s' rm`, `read "$N"` and `declare "$N=rm"` set a name the
//! text never spells, so a value given to it earlier cannot be written out.
//! `fixed_scan::statement_rebinds` knows those builtins; this collects the
//! words it reads while the plain-name reader walks the text, since the scan
//! that belongs to it stops at constructs this reader goes on past.
use super::scan::{binds, leads_redirect, statement_rebinds};

/// The words of each statement still open, one level for each group or
/// substitution, written with their quotes.
pub(super) struct Steps {
    open: Vec<Vec<String>>,
    rebinds: bool,
    unspelled: bool,
}

impl Steps {
    pub(super) fn new() -> Self {
        Self {
            open: vec![vec![String::new()]],
            rebinds: false,
            unspelled: false,
        }
    }

    /// Takes the next stretch of text as the reader took it. `quoted` is true
    /// inside double quotes, `ended` when a command may start after it.
    pub(super) fn take(&mut self, taken: &str, quoted: bool, ended: bool) {
        // The shell drops a joined line break before it reads words.
        if taken == "\\\n" {
            return;
        }
        let first = taken.chars().next();
        if quoted || matches!(first, Some('\\' | '"' | '\'')) {
            return self.push(taken);
        }
        match first {
            Some('$') if taken == "$(" => {
                self.push("$");
                self.open.push(vec![String::new()]);
            }
            Some('$') => self.push(taken),
            Some('#') if taken.len() > 1 => {}
            Some('<') if taken.len() > 3 || taken.starts_with("<<") && taken != "<<<" => {
                self.blank();
            }
            Some('(') => self.open.push(vec![String::new()]),
            Some(')') => self.close(),
            Some('\n' | ';' | '&' | '|' | '{' | '}') if ended => self.end(),
            // The group's own end, which another word may follow.
            Some('}') if self.current().is_empty() => self.end(),
            _ => {
                for character in taken.chars() {
                    match character {
                        ' ' | '\t' | '\n' => self.blank(),
                        '<' | '>' if !leads_redirect(self.current()) => {
                            self.blank();
                            self.push(character.encode_utf8(&mut [0; 4]));
                        }
                        _ => self.push(character.encode_utf8(&mut [0; 4])),
                    }
                }
            }
        }
    }

    /// Whether any statement may set a name the text does not spell.
    pub(super) fn rebinds(&self) -> bool {
        self.rebinds || self.open.iter().any(|words| rebinds(words))
    }

    /// Whether the text leaves open which program a statement starts while it
    /// hands that program an expanded word: `$P -v "$N" rm` may be `printf`.
    pub(super) fn unspelled(&self) -> bool {
        self.unspelled || self.open.iter().any(|words| starts_unspelled(words))
    }

    fn current(&self) -> &str {
        self.open
            .last()
            .and_then(|words| words.last())
            .map_or("", String::as_str)
    }

    fn push(&mut self, text: &str) {
        if let Some(word) = self.open.last_mut().and_then(|words| words.last_mut()) {
            word.push_str(text);
        }
    }

    fn blank(&mut self) {
        if let Some(words) = self.open.last_mut() {
            words.push(String::new());
        }
    }

    fn end(&mut self) {
        if let Some(words) = self.open.last_mut() {
            let ended = std::mem::replace(words, vec![String::new()]);
            self.rebinds |= rebinds(&ended);
            self.unspelled |= starts_unspelled(&ended);
        }
    }

    fn close(&mut self) {
        self.end();
        if self.open.len() > 1 {
            self.open.pop();
        }
    }
}

/// `read D{IR,X}` spells its names only once the braces are read.
fn rebinds(words: &[String]) -> bool {
    let spelled = |word: &str| word.replace(['\'', '"', '\\'], "");
    let sets = words.iter().any(|word| {
        let word = spelled(word);
        binds(&word) && !matches!(word.as_str(), "print" | "printf" | "wait")
    });
    statement_rebinds(words)
        || (sets
            && words
                .iter()
                .any(|word| word.contains('{') && (word.contains(',') || word.contains(".."))))
}

fn starts_unspelled(words: &[String]) -> bool {
    let mut words = words
        .iter()
        .filter(|word| !word.is_empty())
        .skip_while(|word| OPENS.contains(&word.as_str()) || sets_a_name(word));
    words.next().is_some_and(|program| program.contains('$'))
        && words.any(|word| word.contains('$'))
}

/// Words a command may follow in the same statement.
const OPENS: &[&str] = &[
    "do", "then", "else", "elif", "while", "until", "if", "!", "time", "command", "builtin",
];

fn sets_a_name(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}
