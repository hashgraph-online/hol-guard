//! The names `xargs` takes from a file, judged as operands the command spells.
//!
//! The box would refuse a name it withholds, but only as a second wall. Guard
//! reads the list itself, splits it the way `xargs` does and judges every name
//! before the command may enter. The launch asks for the decision again, so a
//! list changed in between is read again. A list that cannot be read, or a way of
//! splitting that is not known, keeps the decision.

use super::super::super::super::credential_names::credential_operand;
use super::super::super::budget;
use super::feeds::{nothing_at, program, Flow, Input, Source};
use super::parts::{parts, readable, split, unbraced};
use super::{groups::Groups, launch, Launched, Reach, Walk};
use crate::credential_patterns::withholds;
use crate::pretool::workspace_contained::started::names::plain_name;
use crate::CanonicalCommandV1;
use std::path::{Component, Path, PathBuf};

const MAX_LIST_BYTES: usize = 32 * 1024;
const MAX_NAMES: usize = 400;

impl Walk<'_> {
    /// Note the words `xargs` runs from `folder` with the names `input` holds.
    /// `None` when the names cannot be read or one may not be handed on.
    pub(super) fn hand(
        &mut self,
        options: &[&str],
        inner: &[&str],
        input: &Input,
        folder: &Path,
    ) -> Option<()> {
        let words = self.with_names(options, inner, input, folder)?;
        if !words.is_empty() {
            let words: Vec<String> = words.iter().map(|word| launch::quoted(word)).collect();
            self.reach.handed.push(Launched {
                text: words.join(" "),
                folder: folder.to_path_buf(),
            });
        }
        Some(())
    }

    /// The words `xargs` runs once it has added every name it is handed, which
    /// is none when the input is not in the text. `None` when the names cannot
    /// be read or one of them may not be handed on.
    fn with_names(
        &self,
        options: &[&str],
        inner: &[&str],
        input: &Input,
        folder: &Path,
    ) -> Option<Vec<String>> {
        let sources = match input {
            Input::Unseen => return Some(Vec::new()),
            Input::Unread => return None,
            Input::Known(sources) => sources,
        };
        let split = Split::read(options)?;
        if !launch::reads_only(inner.first()?) {
            return None;
        }
        let mut text = String::new();
        for source in sources {
            // The next name would run on from the end of an unfinished line.
            if !text.is_empty() && !text.ends_with(['\n', '\0']) {
                return None;
            }
            match source {
                Source::Text(words) => text.push_str(words),
                Source::File(name, folders) => self.read_list(name, folders, &mut text)?,
            }
        }
        let names = split.names(&text)?;
        if names.is_empty() {
            return Some(Vec::new());
        }
        let mut words = Vec::new();
        for word in inner {
            match split
                .marker
                .as_deref()
                .filter(|marker| word.contains(marker))
            {
                None => words.push((*word).to_owned()),
                // An option that takes a name is not judged as a path.
                Some(_) if words.is_empty() || word.starts_with('-') => return None,
                Some(marker) => {
                    for name in &names {
                        let word = word.replace(marker, name);
                        self.ordinary(&word, folder).then_some(())?;
                        words.push(word);
                    }
                }
            }
        }
        if split.marker.is_none() {
            for name in names {
                self.ordinary(&name, folder).then_some(())?;
                words.push(name);
            }
        }
        Some(words)
    }

    /// Add what the list `name` holds in each of `folders` to `text`. A list
    /// that is not there hands on nothing: the shell fails before it runs the
    /// command.
    fn read_list(&self, name: &str, folders: &[PathBuf], text: &mut String) -> Option<()> {
        if name == "/dev/null" {
            return Some(());
        }
        let own = name.rsplit('/').next()?;
        let named_again = self.fed.changes && self.fed.text.matches(own).count() > 1;
        if self.fed.changed || named_again || budget::spent() {
            return None;
        }
        for folder in folders {
            if !text.is_empty() && !text.ends_with(['\n', '\0']) {
                return None;
            }
            self.ordinary(name, folder).then_some(())?;
            // The workspace may itself be reached through a link. No step
            // below it may be one.
            let list = self.root.join(self.below(&plain(folder, name)?)?);
            match guard_secure_fs::read_bounded(&list, MAX_LIST_BYTES) {
                Ok(read) => text.push_str(&String::from_utf8(read.bytes).ok()?),
                Err(_) if nothing_at(&list) => {}
                Err(_) => return None,
            }
        }
        Some(())
    }

    fn below(&self, path: &Path) -> Option<PathBuf> {
        path.strip_prefix(self.workspace)
            .or_else(|_| path.strip_prefix(&self.root))
            .ok()
            .map(Path::to_path_buf)
    }

    /// Whether `name`, handed to a program run from `folder`, is a file or
    /// folder of the workspace that nothing withholds.
    fn ordinary(&self, name: &str, folder: &Path) -> bool {
        if name.is_empty()
            || name.starts_with(['-', '~'])
            || name.contains(['*', '?', '{'])
            || name.chars().any(char::is_control)
            || credential_operand(name, folder)
        {
            return false;
        }
        let Some(plain) = plain(folder, name) else {
            return false;
        };
        let hidden = |path: &Path| {
            self.below(path)
                .is_none_or(|below| below.to_str().is_none_or(withholds))
        };
        if hidden(&plain) {
            return false;
        }
        let Ok(real) = plain.canonicalize() else {
            // A name with nothing behind it opens nothing. A link to nothing
            // may lead anywhere.
            return nothing_at(&plain) && self.inside(&plain) == Some(true);
        };
        real.starts_with(&self.root)
            && !hidden(&real)
            && real
                .metadata()
                .is_ok_and(|found| found.is_dir() || found.is_file() && one_name(&found))
    }
}

/// Whether a file has no second name, which could be one that is withheld.
fn one_name(found: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::MetadataExt::nlink(found) == 1
    }
    #[cfg(not(unix))]
    {
        let _ = found;
        false
    }
}

/// The path `name` spells from `folder`.
fn plain(folder: &Path, name: &str) -> Option<PathBuf> {
    let mut plain = PathBuf::new();
    for part in folder.join(name).components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                if !plain.pop() {
                    return None;
                }
            }
            other => plain.push(other),
        }
    }
    Some(plain)
}

/// What each `xargs` of a command that cannot be followed is handed. Its
/// folders are not known, so names count only when nothing moves the shell.
/// `None` when the names cannot be told.
pub(in crate::pretool) fn listed(
    model: &CanonicalCommandV1,
    workspace: &Path,
    home: Option<&Path>,
) -> Option<Reach> {
    if !model.normalized_text.contains("xargs") {
        return Some(Reach::default());
    }
    let text = unbraced(&readable(&model.normalized_text));
    let parts = parts(model).or_else(|| split(&text))?;
    let mut walk = Walk::new(model, workspace, home)?;
    let flow = Flow::read(&text, &parts, Groups::read(&text).defines_function);
    let named = |words: &[&str], names: &[&str]| {
        words
            .first()
            .is_some_and(|word| names.contains(&plain_name(word).as_str()))
    };
    let moves = parts
        .iter()
        .any(|part| named(&program(&part.words), &["cd", "pushd", "popd"]));
    let from = [workspace.to_path_buf()];
    walk.fed.enter(&flow, &text);
    let mut printed = Input::Unseen;
    for (index, part) in parts.iter().enumerate() {
        walk.reach.twice |= flow.twice(index);
        let input = flow.input(index, &from, &Input::Unseen, printed);
        let words = program(&part.words);
        let runs_text = words.first().is_some_and(|word| {
            let name = plain_name(word);
            launch::launches(&name) || name == "eval"
        });
        let script = |word: &&str| word.contains("xargs") && word.contains(char::is_whitespace);
        if runs_text && words.iter().any(script) {
            return None;
        }
        let fed = !matches!(input, Input::Unseen);
        if fed && words.iter().any(|word| plain_name(word) == "xargs") {
            if moves || !named(&words, &["xargs"]) {
                return None;
            }
            let (options, inner) = words[1..].split_at(launch::xargs_options(&words[1..])?);
            walk.hand(options, inner, &input, workspace)?;
        }
        printed = flow.printed(index, &parts, &input, &from);
        walk.fed.changed |= flow.changes(index);
    }
    Some(walk.reach)
}

/// Whether a part of `model` itself has a pipe and a redirection to read from.
pub(in crate::pretool) fn fed_twice(model: &CanonicalCommandV1) -> bool {
    let text = unbraced(&readable(&model.normalized_text));
    parts(model).or_else(|| split(&text)).is_none_or(|parts| {
        let flow = Flow::read(&text, &parts, Groups::read(&text).defines_function);
        (0..parts.len()).any(|index| flow.twice(index))
    })
}

/// How `xargs` splits its input into names.
struct Split {
    null: bool,
    /// What `-I` replaces. Each line is then one name.
    marker: Option<String>,
}

impl Split {
    fn read(options: &[&str]) -> Option<Self> {
        let mut split = Self {
            null: false,
            marker: None,
        };
        let mut groups_names = false;
        let mut words = options.iter().copied();
        while let Some(word) = words.next() {
            if word == "--" {
                break;
            }
            if let Some(long) = word.strip_prefix("--") {
                let (name, value) = match long.split_once('=') {
                    Some((name, value)) => (name, Some(value)),
                    None => (long, None),
                };
                match name {
                    "null" => split.null = true,
                    "no-run-if-empty" | "verbose" | "exit" => {}
                    "max-args" | "max-procs" | "max-chars" => {
                        groups_names |= name == "max-args";
                        if value.is_none() {
                            words.next()?;
                        }
                    }
                    "max-lines" => groups_names = true,
                    "replace" => split.marker = Some(value.unwrap_or("{}").to_owned()),
                    _ => return None,
                }
                continue;
            }
            let letters = word.strip_prefix('-')?;
            for (at, letter) in letters.char_indices() {
                let rest = &letters[at + letter.len_utf8()..];
                match letter {
                    '0' => split.null = true,
                    'r' | 't' | 'x' => continue,
                    'i' => {
                        split.marker = Some(if rest.is_empty() { "{}" } else { rest }.to_owned())
                    }
                    'l' => groups_names = true,
                    'I' | 'L' | 'n' | 'P' | 's' => {
                        let value = if rest.is_empty() { words.next()? } else { rest };
                        groups_names |= matches!(letter, 'L' | 'n');
                        if letter == 'I' {
                            split.marker = Some(value.to_owned());
                        }
                    }
                    _ => return None,
                }
                if letter != '0' {
                    break;
                }
            }
        }
        // Which of the two wins depends on the version and their order.
        let clear = |marker: &String| !marker.is_empty() && !groups_names;
        split.marker.as_ref().is_none_or(clear).then_some(split)
    }

    fn names(&self, text: &str) -> Option<Vec<String>> {
        let names: Vec<String> = if self.null {
            let text = text.strip_suffix('\0').unwrap_or(text);
            if text.is_empty() {
                return Some(Vec::new());
            }
            text.split('\0').map(str::to_owned).collect()
        } else if self.marker.is_some() {
            // Quotes, and blanks at the end, are read differently by each system.
            let lines = text
                .split('\n')
                .map(|line| line.trim_start_matches([' ', '\t']))
                .filter(|line| !line.is_empty());
            let odd =
                |line: &str| line.contains(['\'', '"', '\\', '\0']) || line.ends_with([' ', '\t']);
            lines
                .map(|line| (!odd(line)).then(|| line.to_owned()))
                .collect::<Option<_>>()?
        } else {
            words(text)?
        };
        (names.len() <= MAX_NAMES).then_some(names)
    }
}

/// The names in `text`, apart at blanks, with quotes and backslashes read as
/// `xargs` reads them. `None` when a quote is not closed on its line.
fn words(text: &str) -> Option<Vec<String>> {
    let mut names = Vec::new();
    let mut name: Option<String> = None;
    let mut characters = text.chars();
    while let Some(c) = characters.next() {
        match c {
            '\0' => return None,
            ' ' | '\t' | '\n' => names.extend(name.take()),
            // Other blanks part names on one system and not on another.
            c if c.is_whitespace() => return None,
            '\'' | '"' => {
                let name = name.get_or_insert_with(String::new);
                loop {
                    match characters.next()? {
                        '\n' => return None,
                        next if next == c => break,
                        next => name.push(next),
                    }
                }
            }
            '\\' => name
                .get_or_insert_with(String::new)
                .push(characters.next()?),
            c => name.get_or_insert_with(String::new).push(c),
        }
    }
    names.extend(name);
    Some(names)
}

#[cfg(all(test, unix))]
#[path = "workspace_contained_entry_reach_listed_tests.rs"]
mod tests;
