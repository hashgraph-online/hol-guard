//! Earlier steps a printed value cannot see: a discarded stream and a plain
//! shell variable.
//!
//! `ls -la | head; for f in a b; do echo "$f rows=$(wc -l < $f)"; jq . "$f"
//! 2>/dev/null; done` prints what each read shows. Two things ahead of the
//! slot used to refuse it although neither changes what the inner command
//! reads or where the print goes:
//!
//! - `2>/dev/null`, `>/dev/null`, `&>/dev/null` or a descriptor copy such as
//!   `2>&1` on an earlier command. Each names no file but the null device and
//!   writes nothing anyone reads; reading it as a whole keeps its `&` from
//!   being taken for a separator. `>|`, `<`, `<>`, `>&-` and every other
//!   target still refuse the slot.
//! - `name=value` for a lowercase name, which the shell keeps to itself: it
//!   reaches no program unless already exported, and no shell reads it for
//!   itself. zsh's special arrays (`functions`, `aliases`, `options`, …), the
//!   names tied to a search path and the `*_proxy` names programs read from
//!   the environment keep the refusal, as do `NAME+=`, `NAME[i]=` and every
//!   uppercase name.

/// The index just past a redirect at `at` that sends a stream only to the
/// null device or copies one descriptor to another, or `None`.
pub(super) fn discarded_end(chars: &[char], at: usize) -> Option<usize> {
    let mut index = at;
    if chars.get(index) == Some(&'&') {
        index += 1;
        if chars.get(index) != Some(&'>') {
            return None;
        }
    } else if chars.get(index) != Some(&'>') {
        return None;
    }
    index += 1;
    let both = chars.get(at) == Some(&'&');
    if chars.get(index) == Some(&'>') {
        index += 1;
    }
    if !both && chars.get(index) == Some(&'&') {
        let digits = chars[index + 1..]
            .iter()
            .take_while(|value| value.is_ascii_digit())
            .count();
        if digits == 0 {
            return None;
        }
        index += 1 + digits;
    } else {
        while matches!(chars.get(index), Some(' ' | '\t')) {
            index += 1;
        }
        let target: Vec<char> = "/dev/null".chars().collect();
        if chars.get(index..index + target.len()) != Some(target.as_slice()) {
            return None;
        }
        index += target.len();
    }
    chars
        .get(index)
        .is_none_or(|value| value.is_ascii_whitespace() || matches!(value, ';' | '&' | '|'))
        .then_some(index)
}

/// Whether `word`, read up to and including its `=`, assigns a lowercase
/// shell variable no shell or program reads for itself.
pub(super) fn inert_assignment(word: &str) -> bool {
    let Some(name) = word.strip_suffix('=') else {
        return false;
    };
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first == '_')
        && characters.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && !name.ends_with("proxy")
        && !SPECIAL_NAMES
            .split_ascii_whitespace()
            .any(|special| special == name)
}

/// Lowercase names zsh or Bash read or act on for themselves.
const SPECIAL_NAMES: &str = "aliases argv builtins cdpath commands dirstack dis_aliases \
    dis_builtins dis_functions dis_galiases dis_patchars dis_reswords dis_saliases fignore \
    fpath funcfiletrace funcsourcetrace funcstack functions functions_source functrace \
    galiases histchars history historywords jobdirs jobstates jobtexts keymaps mailpath \
    manpath module_path modules nameddirs options parameters patchars path pipestatus prompt \
    psvar reswords saliases signals status termcap terminfo userdirs usergroups watch \
    widgets zsh_eval_context zsh_scheduled_events";
