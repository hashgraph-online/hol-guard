//! Launches and values inside compound text the parser leaves uncertain, each
//! read as the same words standing on their own: a launch behind a redirect
//! into a literal path, an inline program run from a list or a loop, a path
//! rooted at a quoted parameter, and a plain shell variable.
use super::prefix;
use super::redirections::without_redirections;
use super::{background_pipeline, literal_redirects_only, unquoted_literal};
use crate::pretool::PathContext;
use crate::CanonicalCommandV1;

#[path = "native_command_unmodeled_inline_sources.rs"]
pub(super) mod inline_sources;
#[path = "native_command_unmodeled_listed_script.rs"]
pub(super) mod listed_script;
#[path = "native_command_unmodeled_quoted_operand.rs"]
mod quoted_operand;
#[cfg(test)]
use inline_sources::changes_directory;
pub(super) use inline_sources::{listed_inline_sources, past_reserved_words};
pub(super) use loadable::inert_output;

/// Whether the only part of the command the parser could not read is a
/// redirect into a literal path, so the launch it carries is the one the same
/// text without that redirect runs.
///
/// `node server.js > /tmp/x.log 2>&1 &` runs what `node server.js &` runs and
/// sends its output to a file the text names. The redirect reason wins the
/// parser's scan, so the launch kept no segments, its script read as a file
/// nobody opened, and the dev server blocked outright with no approval left
/// to give it, while the same launch without the log file reached review. An
/// input redirect or a heredoc can feed the interpreter its program, and a
/// target the text does not spell could be anything, so both keep the
/// failure, as does a pipe a background job feeds.
///
/// A redirect that writes a file the rest of the text names is not a log:
/// `printf '...' > run.js && node run.js` writes the program it then runs, so
/// the launch runs text this scan never saw and keeps the failure.
pub(super) fn redirected_launch(command: &CanonicalCommandV1, context: PathContext<'_>) -> bool {
    command.uncertainty_reason.as_deref() == Some("command_redirect_not_yet_supported")
        && command.wrapper_chain.is_empty()
        && !command.path_overridden
        && launch_models_exactly(&command.normalized_text, context)
}

/// Whether every substitution in the command only prints arguments for a
/// program the text names, and the same text with each one read as the word
/// it prints is a launch this scan models, alone or behind a redirect into a
/// literal path.
///
/// `bash scripts/show-revision.sh $(git rev-parse HEAD | cut -c1-12)` hands
/// the script one argument, exactly as `bash scripts/show-revision.sh 0123abcd`
/// does. The substitution reason left the launch with no segments, so the
/// script read as a file nobody opened and the command blocked outright with
/// no approval left to give it, while the typed-out argument reached review.
/// The substitution reader refuses any output that could become the script
/// path, an interpreter option or inline code, so the program that runs is
/// still the one the text names.
pub(super) fn substituted_launch(command: &CanonicalCommandV1, context: PathContext<'_>) -> bool {
    command.wrapper_chain.is_empty()
        && !command.path_overridden
        // A substitution runs before the script is read by the shell, so
        // one that writes could replace the script this scan read.
        && super::substituted_producers::substitutions_only_read(&command.normalized_text)
        && super::substitution::bounded_substitutions(&command.normalized_text).is_some_and(
            |bounded| {
                bounded.text != command.normalized_text
                    && launch_models_exactly(&bounded.text, context)
            },
        )
}

/// The program text of the script a substituted launch runs, read from the
/// same launch with each substitution standing as the word it prints, so the
/// programs that script names count toward the owners exactly as they do for
/// the launch with its argument typed out. `None` when that launch is not one
/// this scan reads.
pub(super) fn substituted_launch_sources(
    command: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<Vec<String>> {
    let bounded = super::substitution::bounded_substitutions(&command.normalized_text)?;
    let launch = without_redirections(&bounded.text);
    let request = serde_json::from_value(serde_json::json!({ "command": launch })).ok()?;
    let model = crate::parse_command(&request).ok()?;
    crate::pretool::sole_launch_sources(&model, context).or_else(|| {
        crate::pretool::sole_shell_script_source(&model, context).map(|text| vec![text])
    })
}

/// Whether a launch whose script this scan does not read still only hands
/// that script words, the way `bash run.sh $rev` does.
///
/// No expansion may land where a program reads code, as in `trap "$p" EXIT`
/// or `bash "$p"`. A substitution may not read a file this same command
/// writes either: that text is not here to be judged.
pub(super) fn unread_script_takes_words(command: &CanonicalCommandV1) -> bool {
    let text = &command.normalized_text;
    let (Some(mut written), Some(copied), Some(bodies), Some(bounded)) = (
        written_files(text),
        super::substitution::copied_files(text),
        super::substitution::substitution_bodies(text),
        super::substitution::bounded_substitutions(text),
    ) else {
        return false;
    };
    written.extend(copied);
    // A glob or an expansion in the body could spell the written file too.
    let reads_one = |body: &String| {
        !written.is_empty() && could_expand(body)
            || written.iter().any(|file| body.contains(&file_name(file)))
    };
    !bodies.iter().any(reads_one) && super::substitution::expansions_are_arguments(&bounded.text)
}

fn launch_models_exactly(text: &str, context: PathContext<'_>) -> bool {
    let bare = without_redirections(text);
    let literal = unquoted_literal(text);
    // The redirect projection reports nothing for a launch with no redirect,
    // and such a launch moves no data.
    !literal.contains('<')
        && (!super::moves_data(&literal) || literal_redirects_only(text))
        && !background_pipeline(&bare)
        && !writes_a_named_file(text, &bare)
        && crate::pretool::models_exactly(&bare, context)
}

/// The words the output redirects of `text` write to, apart from
/// `/dev/null`. `None` when the scan cannot pick one out.
pub(super) fn written_files(text: &str) -> Option<Vec<&str>> {
    let words = split_unquoted(text, char::is_whitespace)?;
    let words: Vec<&str> = words.into_iter().filter(|word| !word.is_empty()).collect();
    let mut targets = Vec::new();
    for (index, rest) in words.iter().enumerate().flat_map(|(index, word)| {
        redirects_in(word)
            .into_iter()
            .map(move |rest| (index, rest))
    }) {
        let rest = rest.trim_start_matches('|');
        // `>&2` copies a stream, `>&run.js` writes the file.
        let rest = match rest.strip_prefix('&') {
            Some(stream) if stream.starts_with(|c: char| c == '-' || c.is_ascii_digit()) => {
                continue;
            }
            Some(file) => file,
            None => rest,
        };
        let target = match rest {
            "" => match words.get(index + 1) {
                Some(next) => *next,
                None => return None,
            },
            rest => rest,
        };
        // `>run.js&&node run.js` ends the target at the operator, and a
        // process substitution such as `> >(sh)` writes to a command.
        if target.starts_with(['>', '(']) {
            return None;
        }
        let target = target.split([';', '&', '|', ')']).next().unwrap_or(target);
        if target.is_empty() || target.contains('(') {
            return None;
        }
        if target != "/dev/null" {
            targets.push(target);
        }
    }
    Some(targets)
}

/// Whether a redirect in `text` writes a file that `bare`, the same text
/// without its redirects, could name. Words compare by their last path
/// component with every quote and escape removed, so `./run.js`,
/// `/work/run.js`, `ru"n.js"` and `r\un.js` all name `run.js`. An
/// interpreter resolves a module without its exact file name, so the stem of
/// the target, any directory on its path and `.` or `..` name it too: `node
/// run` loads `run.js`, and `node ./lib` or `node .` load an `index.js`.
/// Plain output such as `/tmp/x.log` is matched by its exact name only. A
/// word that could expand to a name, through a glob, a brace or a parameter
/// outside single quotes, counts as naming it, as does a target the scan
/// cannot pick out.
fn writes_a_named_file(text: &str, bare: &str) -> bool {
    let Some(targets) = written_files(text) else {
        return true;
    };
    let Some(spelled) = split_unquoted(bare, |character| {
        character.is_whitespace() || matches!(character, ';' | '&' | '|' | '(' | ')' | '=')
    }) else {
        return true;
    };
    if targets.is_empty() {
        return false;
    }
    let spelled: Vec<&str> = spelled
        .into_iter()
        .filter(|word| !word.is_empty())
        .collect();
    // A target the text does not spell exactly could be any file.
    if targets.iter().any(|word| could_expand(word)) {
        return true;
    }
    // `echo "exit $?" >> run.log` records the status of the run before it.
    // The status is a number, so a word holding it can name the written file
    // only when that file's path holds a digit, as `0.js` or `0/index.js`
    // would: `node $?` loads `0/index.js` and `lib$?` names `lib0/`.
    let mut numbered = false;
    for word in &spelled {
        let found = expansion(word);
        if found.any {
            return true;
        }
        numbered |= found.number;
    }
    if numbered
        && targets.iter().any(|target| {
            unquoted_word(target)
                .bytes()
                .any(|byte| byte.is_ascii_digit())
        })
    {
        return true;
    }
    // Only a word an interpreter could load names the written file: reading
    // the output back, or passing it to a script as data, runs nothing new.
    let loadable = loadable::loadable_words(bare).unwrap_or_else(|| spelled.clone());
    let names: Vec<String> = loadable
        .iter()
        .filter(|word| !word.is_empty())
        .map(|word| file_name(word))
        .collect();
    let dotted = names.iter().any(|name| matches!(name.as_str(), "." | ".."));
    targets.iter().any(|target| {
        let target = unquoted_word(target);
        let written = target.rsplit('/').next().unwrap_or(&target);
        if loadable::inert_output(written) {
            return names.iter().any(|name| name == written);
        }
        dotted
            || target
                .split('/')
                .filter(|part| !part.is_empty())
                .any(|part| {
                    names
                        .iter()
                        .filter(|name| !name.is_empty())
                        .any(|name| name == part || loadable::stem(name) == loadable::stem(part))
                })
    })
}

/// The word with its quotes and escapes removed.
fn unquoted_word(word: &str) -> String {
    word.chars()
        .filter(|character| !matches!(character, '\'' | '"' | '\\'))
        .collect()
}

/// The text after each redirect operator in one word, up to the next one: a
/// `>` that stands outside quotes and escapes, with `>>` read as one
/// operator. `'x'>run.js` writes `run.js`, while `'a>b'` and `a\>b` redirect
/// nothing, and `2>&1>log` yields `&1` and `log`.
fn redirects_in(word: &str) -> Vec<&str> {
    let mut operators = Vec::new();
    let (mut single, mut double, mut escaped) = (false, false, false);
    for (index, character) in word.char_indices() {
        if single {
            single = character != '\'';
        } else if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '\'' && !double {
            single = true;
        } else if character == '"' {
            double = !double;
        } else if character == '>' && !double {
            operators.push(index);
        }
    }
    operators
        .iter()
        .enumerate()
        .filter(|(position, at)| operators.get(position + 1) != Some(&(**at + 1)))
        .map(|(position, at)| {
            let end = operators.get(position + 1).copied().unwrap_or(word.len());
            &word[at + 1..end]
        })
        .collect()
}

/// The last non-empty path component of a word with its quotes and escapes
/// removed. `lib/` names `lib`, and a word with no component left, such as
/// `./` or `/`, names the directory itself as `.` does.
fn file_name(word: &str) -> String {
    let word = unquoted_word(word);
    let name = word.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    match name {
        "" => ".".to_owned(),
        name => name.to_owned(),
    }
}

/// What the shell could expand a word into beyond the text it spells.
#[derive(Default)]
struct Expansion {
    /// A glob or a brace outside quotes, or a parameter outside single quotes
    /// other than `$!` (the last job's process ID), `$?` or `$#`.
    any: bool,
    /// A `$?` exit status or a `$#` argument count outside single quotes.
    /// Each expands to a decimal number and nothing else.
    number: bool,
}

/// Whether the shell could expand the word into a name it does not spell.
/// `$?` and `$#` expand to digits only; [`Expansion::number`] reports them so
/// the caller can check whether digits could complete the name.
fn expansion(word: &str) -> Expansion {
    let chars: Vec<char> = word.chars().collect();
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut found = Expansion::default();
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        index += 1;
        if single {
            single = character != '\'';
        } else if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '\'' && !double {
            single = true;
        } else if character == '"' {
            double = !double;
        } else if character == '$' {
            match chars.get(index) {
                Some('!') => {}
                // The `?` or `#` is the parameter's name, not a glob or a
                // comment, so it is consumed with the `$`.
                Some('?' | '#') => {
                    found.number = true;
                    index += 1;
                }
                _ => found.any = true,
            }
        } else if !double && matches!(character, '*' | '?' | '[' | '{') {
            found.any = true;
        }
    }
    found
}

fn could_expand(word: &str) -> bool {
    let found = expansion(word);
    found.any || found.number
}

/// The text between the characters `split` picks out that stand outside
/// quotes, so an inline program such as `'console.log(a); b()'` stays whole.
/// `None` when a quote is left open.
pub(super) fn split_unquoted(shell: &str, split: impl Fn(char) -> bool) -> Option<Vec<&str>> {
    let (mut pieces, mut start) = (Vec::new(), 0);
    let (mut single, mut double, mut escaped) = (false, false, false);
    for (index, character) in shell.char_indices() {
        if single {
            single = character != '\'';
        } else if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' {
            double = !double;
        } else if !double && character == '\'' {
            single = true;
        } else if !double && split(character) {
            pieces.push(&shell[start..index]);
            start = index + character.len_utf8();
        }
    }
    pieces.push(&shell[start..]);
    (!single && !double && !escaped).then_some(pieces)
}

/// Whether every `$` in the text opens a parameter, inside double quotes,
/// that stands as a segment of a path: `"$HOME/Downloads/x"`,
/// `"${ROOT}/src"` or `"$HOME/Downloads/$name"`.
///
/// `find "$HOME/Downloads/widgets" -type f -exec basename {} \;` searches a
/// directory under the home the shell already knows. The quotes keep the
/// value one word and the slashes around it keep that word a path, so nothing
/// the value holds can become a find action, an operator or a program.
/// Refusing every `$` left that listing blocked outright, while the same
/// search under a relative root reached review. Requiring a `/` only after
/// the parameter refused the leaf of a path the loop variable names, so
/// `artifact_path="$HOME/Downloads/w/$file"` inside a `for` body blocked with
/// no approval left to give, while the same path with a literal last segment
/// reviewed.
pub(crate) fn parameters_only_root_paths(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut index = 0;
    while let Some(&character) = chars.get(index) {
        index += 1;
        if single {
            single = character != '\'';
            continue;
        }
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' => escaped = true,
            '\'' if !double => single = true,
            '"' => double = !double,
            '$' => {
                let Some(after) = double.then(|| path_parameter_end(&chars, index)).flatten()
                else {
                    return false;
                };
                index = after;
            }
            _ => {}
        }
    }
    !single && !double
}

/// The index past `NAME` or `{NAME}` at `start`, when the parameter stands
/// as a segment of a path: a `/` follows it, or one precedes its `$`.
fn path_parameter_end(chars: &[char], start: usize) -> Option<usize> {
    let braced = chars.get(start) == Some(&'{');
    let name = start + usize::from(braced);
    let length = chars[name.min(chars.len())..]
        .iter()
        .take_while(|character| character.is_ascii_alphanumeric() || **character == '_')
        .count();
    if length == 0 || chars[name].is_ascii_digit() {
        return None;
    }
    let mut end = name + length;
    if braced {
        (chars.get(end) == Some(&'}')).then_some(())?;
        end += 1;
    }
    let rooted = chars.get(end) == Some(&'/');
    // `start` stands one past the `$`, so the character before the parameter
    // is two back from it.
    let segment = start >= 2 && chars[start - 2] == '/';
    (rooted || segment).then_some(end)
}

/// `nodepath="$HOME/.nvm/..."`: a plain shell variable the text sets for its
/// own later words.
///
/// A lowercase name is not one the programs a command runs read from their
/// environment, and `ordinary_name` refuses the ones a shell ties to its own
/// state (zsh's `path`, `cdpath` and `fpath`) or that name a proxy, a package
/// manager setting or a credential. The value may expand a parameter only as
/// the quoted root of a path, so `x=$SECRET` still moves data, as does any
/// substitution. A command word built from the variable is refused wherever
/// it stands, so the text still names every program it runs.
pub(super) fn binds_a_shell_variable(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, value)| {
        name.chars().any(|character| character.is_ascii_lowercase())
            && crate::pretool::generic::chain_literals::shell_variable::ordinary_shell_variable(
                name,
            )
            && (!value.contains('$') || parameters_only_root_paths(value))
    })
}

/// `D=/tmp/run;`: an uppercase scratch name set as a statement of its own
/// before a loop that reads it.
///
/// The caller asks only for an assignment that stands alone. A prefix such as
/// `FOO=1 sort` puts the name in the environment of the program it precedes,
/// and programs read uppercase names from there, so a prefix still moves data.
/// A standalone assignment is not exported: only the text's own later words
/// see it. `ordinary_name` refuses the uppercase names a shell, Git, a package
/// manager, a cloud CLI or a credential reads, and the value may expand
/// nothing, so the literal is all the variable can hold and no secret or
/// parameter reaches it. `ROOT="$HOME/x"` still moves data. Refusing the
/// literal form made `D=/tmp/x; for t in a b; do cat "$D/$t.log"; done` an
/// evaluation failure with no approval to give, while the same chain without
/// the loop reached review.
pub(super) fn binds_a_scratch_name(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, value)| {
        crate::pretool::generic::chain_literals::shell_variable::ordinary_shell_variable(name)
            && !value.contains(['$', '`'])
    })
}

#[cfg(test)]
#[path = "native_command_unmodeled_compound_tests.rs"]
mod tests;

#[path = "native_command_unmodeled_loadable.rs"]
mod loadable;
