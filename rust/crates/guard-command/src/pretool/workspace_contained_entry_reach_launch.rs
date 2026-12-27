//! What a segment's program starts: wrappers, folder options, `xargs`,
//! `find -exec`, `fd -x` and shell text.

use super::feeds::Input;
use super::{assignment, redirection, Launched, Walk};
use crate::pretool::workspace_contained::entry::harm::archives::packs_over;
use crate::pretool::workspace_contained::started::names::{edited_in_place, plain_name};
use options::{EnvStep, Options};
use std::path::Path;

#[path = "workspace_contained_entry_reach_folders.rs"]
mod folders;
#[path = "workspace_contained_entry_reach_options.rs"]
mod options;
#[path = "workspace_contained_entry_reach_wrapped.rs"]
mod wrapped;

const SHELLS: [&str; 6] = ["ash", "bash", "dash", "ksh", "sh", "zsh"];
/// Programs that lose work on names the command does not spell.
const DESTROYERS: [&str; 14] = [
    "cp", "dd", "install", "ln", "mv", "patch", "rm", "rmdir", "rsync", "shred", "srm", "tee",
    "truncate", "unlink",
];
/// How deep one launched command may launch another.
const MAX_LAUNCHES: usize = 4;

impl Walk<'_> {
    /// Read the command `words` runs from `folder`: peel wrappers and note
    /// what it launches.
    pub(super) fn command(&mut self, words: &[&str], folder: &Path, depth: usize) -> Option<()> {
        let Some((first, rest)) = words.split_first() else {
            return Some(());
        };
        let program = plain_name(first);
        let program = program.as_str();
        if depth > MAX_LAUNCHES {
            return None;
        }
        let without = without_redirections(rest);
        let rest = &without[..];
        if program == "env" {
            return self.env(rest, folder, depth);
        }
        if let Some(spec) = options::wrapper(program) {
            return self.wrapped(program, &spec, rest, folder, depth);
        }
        if wrapped::reads(program) {
            return self.shaped(program, rest, folder, depth);
        }
        match program {
            "git" | "make" | "gmake" | "tar" => self.folder_option(program, rest, folder),
            "xargs" => {
                let (options, inner) = rest.split_at(xargs_options(rest)?);
                if destroys(inner) {
                    return None;
                }
                let input = self.fed.input.clone();
                if self.hand(options, inner, &input, folder).is_none() {
                    self.reach.unlisted = true;
                }
                // What it starts is not given the rest of the input.
                if !matches!(input, Input::Unseen) {
                    self.fed.input = Input::Unread;
                }
                self.launch(inner, folder, depth)?;
                self.fed.input = input;
                Some(())
            }
            "parallel" => self.parallel(rest, folder, depth),
            "find" => self.find(rest, folder, depth),
            "fd" | "fdfind" => {
                let Some((head, after)) = exec_of_fd(rest) else {
                    return Some(());
                };
                let mut inner: Vec<&str> = head.into_iter().collect();
                inner.extend_from_slice(until_terminator(&rest[after..]));
                if destroys(&inner) {
                    return None;
                }
                self.launch(&inner, folder, depth)
            }
            "eval" => {
                // `eval` runs in this shell, so a move inside it cannot be followed.
                let text = rest.join(" ");
                let moves = text
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|word| matches!(word, "cd" | "pushd" | "popd"));
                if moves {
                    return None;
                }
                self.script(&text, folder, depth)
            }
            // `fish` text is not shell text, so it cannot be followed.
            "fish"
                if rest
                    .iter()
                    .any(|word| word.starts_with("-c") || word.starts_with("--command")) =>
            {
                None
            }
            shell if SHELLS.contains(&shell) => match options::shell_text(rest)? {
                Some(text) => self.script(text, folder, depth),
                None => Some(()),
            },
            _ => Some(()),
        }
    }

    /// Step past `timeout`, `nice` and the like to the program they run.
    fn wrapped(
        &mut self,
        program: &str,
        spec: &Options,
        rest: &[&str],
        folder: &Path,
        depth: usize,
    ) -> Option<()> {
        let mut at = options::operands(rest, spec)?;
        // `command -v` and `-V` only look a name up.
        if program == "command" && rest[..at].iter().any(|word| word.contains(['v', 'V'])) {
            return Some(());
        }
        if program == "timeout" {
            at += 1;
        }
        self.launch(rest.get(at..).unwrap_or_default(), folder, depth)
    }

    /// `env` options and assignments, then the command.
    fn env(&mut self, rest: &[&str], folder: &Path, depth: usize) -> Option<()> {
        let mut folder = folder.to_path_buf();
        let mut at = 0;
        while let Some(word) = rest.get(at) {
            if assignment(word) {
                at += 1;
                continue;
            }
            if !word.starts_with('-') {
                break;
            }
            let (step, after) = options::env_word(rest, at)?;
            match step {
                Some(EnvStep::Chdir(target)) => {
                    folder = self.resolve(&folder, target)?;
                    self.note(&folder);
                }
                Some(EnvStep::Split(text, from)) => {
                    let mut text = text.to_owned();
                    for word in rest.get(from..).unwrap_or_default() {
                        text.push(' ');
                        text.push_str(&quoted(word));
                    }
                    return self.script(&text, &folder, depth);
                }
                None => {}
            }
            at = after;
        }
        self.launch(rest.get(at..).unwrap_or_default(), &folder, depth)
    }

    /// `parallel` hands its command to a shell, with the arguments after `:::`.
    /// Without a command, the arguments or the input are the commands.
    fn parallel(&mut self, rest: &[&str], folder: &Path, depth: usize) -> Option<()> {
        let inner = &rest[options::operands(rest, &options::PARALLEL)?..];
        let end = inner
            .iter()
            .position(|word| word.starts_with(":::"))
            .unwrap_or(inner.len());
        let inner = &inner[..end];
        let text = inner.join(" ");
        let words: Vec<&str> = text.split_whitespace().collect();
        if words.is_empty() || destroys(&words) {
            return None;
        }
        self.script(&text, folder, depth)
    }

    /// `git -C`, `make -C` and `tar -C`. Git's folder has to be in the
    /// workspace. The others may name a folder beside it, which the screens
    /// then judge, but not one of the user's own.
    fn folder_option(&mut self, program: &str, rest: &[&str], folder: &Path) -> Option<()> {
        for chain in folders::folders(program, rest)? {
            let mut at_folder = folder.to_path_buf();
            for target in chain {
                let next = self.spelled(&at_folder, target)?;
                if !self.inside(&next)? && (program == "git" || self.private(&next)) {
                    return None;
                }
                at_folder = next;
                self.note(&at_folder);
            }
        }
        Some(())
    }

    /// The commands a `find` runs on what it finds. Its starting points must
    /// stay in the workspace, since the commands run over them.
    fn find(&mut self, rest: &[&str], folder: &Path, depth: usize) -> Option<()> {
        let actions: Vec<usize> = rest
            .iter()
            .enumerate()
            .filter(|(_, word)| matches!(**word, "-exec" | "-execdir" | "-ok" | "-okdir"))
            .map(|(at, _)| at)
            .collect();
        if actions.is_empty() && !rest.contains(&JUDGED_APART) {
            return Some(());
        }
        let follows = rest.iter().any(|word| FIND_FOLLOWS.contains(word));
        let mut starts = folders::find_starts(rest)?;
        if starts.is_empty() {
            starts.push(".");
        }
        for start in starts {
            let start = self.resolve(folder, start)?;
            if follows && folders::may_hold_a_link(&start) {
                return None;
            }
        }
        for at in actions {
            self.launch(until_terminator(&rest[at + 1..]), folder, depth)?;
        }
        Some(())
    }

    /// Record the command `words` that a launcher starts.
    fn launch(&mut self, words: &[&str], folder: &Path, depth: usize) -> Option<()> {
        let words = &without_redirections(words)[..];
        let Some(first) = words.first() else {
            return Some(());
        };
        if first.contains(['$', '`', '{', '*', '?']) {
            return None;
        }
        let text = words.iter().map(|word| quoted(word)).collect::<Vec<_>>();
        self.reach.launched.push(Launched {
            text: text.join(" "),
            folder: folder.to_path_buf(),
        });
        self.command(words, folder, depth + 1)
    }

    /// Record a command text that a shell is handed, and follow it from the
    /// folder that shell starts in.
    fn script(&mut self, text: &str, folder: &Path, depth: usize) -> Option<()> {
        if depth >= MAX_LAUNCHES || text.contains(['$', '`']) || text.trim().is_empty() {
            return None;
        }
        self.reach.launched.push(Launched {
            text: text.to_owned(),
            folder: folder.to_path_buf(),
        });
        self.run(&super::super::parsed(text)?, folder, depth + 1)
    }
}

/// `text` with each `xargs` that starts a program which only reads taken out,
/// so the program is judged with the operands the command shows. One a `find`
/// starts is written out after it the same way. `None` when there is neither,
/// or when an option names a file or cannot be told.
pub(in crate::pretool) fn without_xargs(text: &str) -> Option<String> {
    use crate::parser_segments::{shell_tokens, split_execution_segments};
    let mut characters: Vec<char> = text.chars().collect();
    let mut changed = false;
    for part in split_execution_segments(text, false).ok()? {
        let own: String = characters.get(part.start..part.end)?.iter().collect();
        let words = shell_tokens(&own, false).ok()?;
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let rest = match words.split_first() {
            Some((&"xargs", rest)) => rest,
            Some((&"find", rest)) if rest.contains(&"-exec") => {
                exec_apart(&mut characters[part.start..part.end], rest)?;
                changed = true;
                continue;
            }
            _ => continue,
        };
        let options = options::operands(rest, &options::XARGS)?;
        let program = rest.get(options)?;
        let names_a_file = |word: &&str| {
            word.contains(['/', '~', '$', '`', '\'', '"', '\\']) || word.starts_with("--arg")
        };
        if !super::super::super::unread::XARGS_READERS.contains(program)
            || rest[..options].iter().any(names_a_file)
            || rest[..options].iter().any(|word| word.starts_with("-a"))
        {
            return None;
        }
        // Blank `xargs` and its options where they stand, so the rest of the
        // command keeps its own spelling.
        let mut at = part.start;
        for word in &words[..=options] {
            while characters.get(at).is_some_and(|c| c.is_whitespace()) {
                at += 1;
            }
            let end = at + word.chars().count();
            if characters.get(at..end)?.iter().collect::<String>() != **word {
                return None;
            }
            characters[at..end].fill(' ');
            at = end;
        }
        changed = true;
    }
    changed.then(|| characters.into_iter().collect())
}

const FIND_CHOOSES: &[&str] = &[
    "-P",
    "-a",
    "-iname",
    "-ipath",
    "-maxdepth",
    "-mindepth",
    "-mtime",
    "-name",
    "-not",
    "-o",
    "-path",
    "-prune",
    "-size",
    "-type",
];

/// The options that make `find` go where a link leads.
const FIND_FOLLOWS: &[&str] = &["-H", "-L", "-follow"];
/// Left in a `find` that follows links when its program is written out apart,
/// so the walk still looks for links below its folders. It chooses every file.
const JUDGED_APART: &str = "-true";

/// Write the one program that `find` runs in `text` out as a command after it,
/// when that program only reads and nothing follows it. `None` for a `find` with
/// any option but these, which choose files below the folders it is given: some
/// others take the folders from a file. One that follows links is marked, and
/// read only where its folders hold none.
fn exec_apart(text: &mut [char], rest: &[&str]) -> Option<()> {
    let at = rest.iter().position(|word| *word == "-exec")?;
    let other = |word: &&str| {
        word.starts_with('-') && !FIND_CHOOSES.contains(word) && !FIND_FOLLOWS.contains(word)
    };
    let (end, inner) = rest[at + 1..].split_last()?;
    if !super::super::super::unread::XARGS_READERS.contains(inner.first()?)
        || !matches!(*end, "+" | ";" | "\\;")
        || rest[..at].iter().any(other)
        || inner
            .iter()
            .any(|word| matches!(*word, "+" | ";" | "\\;" | "-exec"))
    {
        return None;
    }
    let spelled: String = text.iter().collect();
    let once = |word: &str| {
        let mut found = spelled.match_indices(word).map(|(at, _)| at);
        found.next().filter(|_| found.next().is_none())
    };
    let exec = spelled[..once(" -exec ")?].chars().count() + 1;
    let length = spelled.trim_end().chars().count();
    let place = spelled[..once(" {} ")?].chars().count() + 1;
    text[exec..exec + "-exec".len()].fill(' ');
    let mut ends = exec;
    if rest[..at].iter().any(|word| FIND_FOLLOWS.contains(word)) {
        for letter in JUDGED_APART.chars() {
            text[ends] = letter;
            ends += 1;
        }
    }
    text[ends] = ';';
    // Any file under the folders `find` was given, which it names itself.
    text[place] = '.';
    text[place + 1] = ' ';
    text[length - usize::from(!end.ends_with('+')) - 1..].fill(' ');
    Some(())
}

/// Where the program `xargs` starts is in the words after `xargs`.
pub(super) fn xargs_options(rest: &[&str]) -> Option<usize> {
    options::operands(rest, &options::XARGS)
}

/// Whether `program` only reads the names `xargs` adds.
pub(super) fn reads_only(program: &str) -> bool {
    super::super::super::unread::XARGS_READERS.contains(&program)
}

/// Whether `xargs`, given the words `rest`, starts such a program.
pub(super) fn starts_a_reader(rest: &[&str]) -> bool {
    xargs_options(rest)
        .and_then(|at| rest.get(at))
        .is_some_and(|program| reads_only(program))
}

/// Whether the command `name` starts is read by the walk, and so is judged as
/// a command of its own.
pub(in crate::pretool) fn launches(name: &str) -> bool {
    matches!(
        name,
        "env" | "fd" | "fdfind" | "find" | "parallel" | "xargs"
    ) || wraps(name)
        || SHELLS.contains(&name)
}

fn wraps(name: &str) -> bool {
    options::wrapper(name).is_some() || wrapped::reads(name)
}

/// Whether `words`, given names the command does not spell, would lose what
/// they name. A wrapper or a shell among them hands the names on.
fn destroys(words: &[&str]) -> bool {
    let loses = |at: usize| {
        let name = plain_name(words[at]);
        DESTROYERS.contains(&name.as_str())
            || edited_in_place(&name, &words[at + 1..]).is_some()
            || packs_over(&name, &words[at + 1..])
    };
    let hands_on = words.first().is_some_and(|word| {
        let name = plain_name(word);
        name == "env" || wraps(&name) || SHELLS.contains(&name.as_str())
    });
    match words.len() {
        0 => false,
        _ if hands_on => (1..words.len()).any(loses),
        _ => loses(0),
    }
}

/// The program `fd` runs when it is in the word of `-x` or `--exec` itself,
/// and where the rest of the command starts.
fn exec_of_fd<'a>(rest: &[&'a str]) -> Option<(Option<&'a str>, usize)> {
    rest.iter().enumerate().find_map(|(at, word)| {
        if let Some(long) = word.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            return matches!(name, "exec" | "exec-batch").then_some((value, at + 1));
        }
        let cluster = word.strip_prefix('-')?;
        let found = cluster.find(['x', 'X'])?;
        // A letter that takes a value owns the rest of the word.
        if cluster[..found].contains(['c', 'd', 'e', 'E', 'j', 'o', 'S', 't']) {
            return None;
        }
        let value = &cluster[found + 1..];
        Some(((!value.is_empty()).then_some(value), at + 1))
    })
}

/// `words` without the launcher's own redirections, which the launched
/// command never sees.
pub(super) fn without_redirections<'a>(words: &[&'a str]) -> Vec<&'a str> {
    let mut kept = Vec::with_capacity(words.len());
    let mut words = words.iter();
    while let Some(word) = words.next() {
        if !redirection(word) {
            kept.push(*word);
        } else if word.trim_end_matches(['&', '|']).ends_with(['<', '>']) {
            words.next();
        }
    }
    kept
}

/// The words of one `-exec` action, up to its `;` or `+`.
fn until_terminator<'a, 'b>(words: &'a [&'b str]) -> &'a [&'b str] {
    let end = words
        .iter()
        .position(|word| matches!(*word, ";" | "\\;" | "+"))
        .unwrap_or(words.len());
    &words[..end]
}

/// `word` written so that a shell reads it back as one word. Wildcards stay
/// bare, so the screens still see them as patterns.
pub(in crate::pretool) fn quoted(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-=:@+,{}~*?".contains(c));
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}
