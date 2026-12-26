//! The peel's lexer: the command text read into words and operators the way
//! the shell splits it, with enough beside each word to tell whether a glob
//! in it can be expanded exactly.
use super::{
    Token, DOUBLE_QUOTED_ESCAPES, OPERATOR, PRESERVE_UNQUOTED_BACKSLASH, UNQUOTED_EXPANSION,
};

/// `lex`, with what a glob expansion needs besides: for each token, the span
/// of the text it came from when it is a word written wholly unquoted whose
/// only expansion is a glob, and whether anything other than such words made
/// the reading inexact.
pub(super) struct Lexed {
    pub(super) tokens: Vec<Token>,
    pub(super) exact: bool,
    pub(super) globs: Vec<Option<(usize, usize)>>,
    pub(super) inexact_beyond_globs: bool,
}

pub(super) fn lex_marked(command: &str) -> Result<Lexed, &'static str> {
    let characters: Vec<char> = command.chars().collect();
    let mut tokens: Vec<Token> = Vec::new();
    let mut word: Option<String> = None;
    let mut exact = true;
    let mut globs: Vec<Option<(usize, usize)>> = Vec::new();
    let mut beyond = false;
    // Where the current word starts, whether any of it was quoted or escaped,
    // and whether an unquoted glob character appeared in it.
    let (mut start, mut quoted_word, mut glob_word) = (0, false, false);
    // How much of the word was read when its first quote or escape came, and
    // whether the word sits where the shell reads `NAME=value` as an
    // assignment: `'CI=1' npm` runs a command named `CI=1`, but the quotes
    // are gone once lexed, so that reading cannot be given back exactly.
    let (mut first_quote, mut at_command) = (None::<usize>, true);
    let mut index = 0;
    while index < characters.len() {
        let character = characters[index];
        if word.is_none() {
            (start, quoted_word, glob_word, first_quote) = (index, false, false, None);
        }
        if character == ' ' || character == '\t' {
            if let Some(value) = word.take() {
                if quoted_assignment_name(&value, first_quote, &mut at_command) {
                    (exact, beyond) = (false, true);
                }
                tokens.push((value, false));
                globs.push((glob_word && !quoted_word).then_some((start, index)));
                beyond |= glob_word && quoted_word;
            }
            index += 1;
        } else if word.is_none() && merge_at(&characters, index) {
            tokens.push(("2>&1".to_owned(), true));
            globs.push(None);
            index += 4;
        } else if word.is_none() && stderr_at(&characters, index) {
            tokens.push(("2>".to_owned(), true));
            globs.push(None);
            index += 2;
        } else if OPERATOR.contains(character) {
            if let Some(value) = word.take() {
                if quoted_assignment_name(&value, first_quote, &mut at_command) {
                    (exact, beyond) = (false, true);
                }
                tokens.push((value, false));
                globs.push((glob_word && !quoted_word).then_some((start, index)));
                beyond |= glob_word && quoted_word;
            }
            let mut end = index;
            while end < characters.len() && OPERATOR.contains(characters[end]) {
                end += 1;
            }
            tokens.push((characters[index..end].iter().collect(), true));
            globs.push(None);
            at_command = true;
            index = end;
        } else if character == '\'' {
            quoted_word = true;
            first_quote.get_or_insert(word.as_ref().map_or(0, String::len));
            let end = characters[index + 1..]
                .iter()
                .position(|character| *character == '\'')
                .map(|offset| index + 1 + offset)
                .ok_or("unterminated quote")?;
            word.get_or_insert_with(String::new)
                .extend(characters[index + 1..end].iter());
            index = end + 1;
        } else if character == '"' {
            quoted_word = true;
            first_quote.get_or_insert(word.as_ref().map_or(0, String::len));
            let buffer = word.get_or_insert_with(String::new);
            index += 1;
            loop {
                let Some(mut quoted) = characters.get(index).copied() else {
                    return Err("unterminated quote");
                };
                if quoted == '"' {
                    index += 1;
                    break;
                }
                if quoted == '\\'
                    && characters
                        .get(index + 1)
                        .is_some_and(|next| DOUBLE_QUOTED_ESCAPES.contains(*next))
                {
                    index += 1;
                    quoted = characters[index];
                } else if quoted == '\\' && characters.get(index + 1) == Some(&'\n') {
                    return Err("line continuation");
                } else if quoted == '$' || quoted == '`' {
                    exact = false;
                    beyond = true;
                }
                buffer.push(quoted);
                index += 1;
            }
        } else if character == '\\' {
            quoted_word = true;
            first_quote.get_or_insert(word.as_ref().map_or(0, String::len));
            if matches!(characters.get(index + 1), None | Some(&'\n')) {
                return Err("unsupported escape");
            }
            if PRESERVE_UNQUOTED_BACKSLASH
                && !crate::command_tokens::windows_backslash_escapes(&characters, index)
            {
                word.get_or_insert_with(String::new).push(character);
                index += 1;
            } else {
                word.get_or_insert_with(String::new)
                    .push(characters[index + 1]);
                index += 2;
            }
        } else if character == '{'
            && word.is_none()
            && characters
                .get(index + 1)
                .is_none_or(|next| *next == ' ' || *next == '\t' || OPERATOR.contains(*next))
        {
            // A lone `{` is the group keyword, not a brace expansion.
            tokens.push(("{".to_owned(), false));
            globs.push(None);
            index += 1;
        } else if character == '{'
            && word.is_none()
            && characters.get(index + 1) == Some(&'}')
            && characters
                .get(index + 2)
                .is_none_or(|next| *next == ' ' || *next == '\t' || OPERATOR.contains(*next))
        {
            // A whole word `{}` has nothing to expand: the shell passes it
            // through as written, as `find -exec` expects.
            tokens.push(("{}".to_owned(), false));
            globs.push(None);
            index += 2;
        } else {
            if matches!(character, '*' | '?' | '[') {
                glob_word = true;
                exact = false;
            } else if (character as u32) < 32
                || UNQUOTED_EXPANSION.contains(character)
                || (word.is_none() && (character == '~' || character == '#'))
                // Bash expands `~` after the first `=` or a later `:` of a
                // word that reads as an assignment, so `X=~/cache` is not
                // literal while an option value like `--prefix=~` is.
                || (character == '~' && word.as_deref().is_some_and(assignment_tilde))
            {
                exact = false;
                beyond = true;
            }
            word.get_or_insert_with(String::new).push(character);
            index += 1;
        }
    }
    if let Some(value) = word.take() {
        if quoted_assignment_name(&value, first_quote, &mut at_command) {
            (exact, beyond) = (false, true);
        }
        tokens.push((value, false));
        globs.push((glob_word && !quoted_word).then_some((start, characters.len())));
        beyond |= glob_word && quoted_word;
    }
    Ok(Lexed {
        tokens,
        exact,
        globs,
        inexact_beyond_globs: beyond,
    })
}

/// Whether `value`, a word just read, is assignment-shaped in a command's
/// leading `NAME=value` run with its name quoted or escaped, which the shell
/// runs as a command name. `first_quote` is how many bytes of `value` came
/// before its first quote or escape. Moves `at_command` off at the first
/// other word. Each word is scanned once here, not once per quote in it.
fn quoted_assignment_name(value: &str, first_quote: Option<usize>, at_command: &mut bool) -> bool {
    if !*at_command {
        return false;
    }
    if crate::parser_executables::assignment_name(value).is_none() {
        *at_command = false;
        return false;
    }
    first_quote.is_some_and(|at| !value[..at].contains('='))
}

/// Whether a `~` following `word` sits where Bash expands it in an
/// assignment: right after the first `=` of `NAME=`, or after a `:` in the
/// value of one.
fn assignment_tilde(word: &str) -> bool {
    let Some((name, value)) = word.split_once('=') else {
        return false;
    };
    let mut name_characters = name.chars();
    let identifier = name_characters
        .next()
        .is_some_and(|first| first == '_' || first.is_ascii_alphabetic())
        && name_characters.all(|next| next == '_' || next.is_ascii_alphanumeric());
    identifier && (value.is_empty() || value.ends_with(':'))
}

/// `2>` as its own operator: a stderr redirect spelled the way the shell
/// reads one, with the digit touching the `>` and no quote between them.
///
/// `cmd 2 >/dev/null` and `cmd '2'>/dev/null` pass `2` to the program and
/// redirect standard output instead. Both leave the digit in the word stream,
/// where the rejoin refuses it rather than writing back a command the shell
/// would read as this redirect. `2>>log` and `2>&2` are not this operator
/// either, so the `>` that follows keeps them out of every rejoin.
fn stderr_at(characters: &[char], index: usize) -> bool {
    characters.get(index..index + 2) == Some(&['2', '>'][..])
        && !matches!(characters.get(index + 2).copied(), Some('&' | '>'))
}

/// `2>&1` as its own operator: the one redirection the sink applies itself.
fn merge_at(characters: &[char], index: usize) -> bool {
    characters.get(index..index + 4) == Some(&['2', '>', '&', '1'][..])
        && (matches!(
            characters.get(index + 4).copied(),
            None | Some(' ' | '\t' | '|' | ';')
        ) || characters.get(index + 4..index + 6) == Some(&['&', '&'][..]))
}

/// Whether `text` is a single Python heredoc with no `cd` in front: nothing
/// is wrapped, so the sink runs it as it stands. Only the first line is
/// shell; the body is the program's source, which the shell never lexes. A
/// comment such as `# it's` is an unbalanced quote to a shell lexer, and
/// lexing the body refused the call, sending a plain inline run to Guard's
/// Python sink instead of the native one.
pub(super) fn unwrapped_python_heredoc(text: &str) -> bool {
    crate::python_heredoc_eval::python_heredoc_argv(text)
        .is_some_and(|argv| argv.first().map(String::as_str) != Some("cd"))
}
