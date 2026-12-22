//! Contained entry judges each part of a command where it runs.
//!
//! The other entry screens read operands from the call's own folder and the
//! program from the head of each segment. A `cd` or `git -C` moves the
//! operands somewhere else, and `xargs`, `find -exec` or `sh -c` puts the
//! program among the arguments. Here the folders a segment may run in are
//! followed, and a launched command is read as a command of its own.
//!
//! A folder outside the workspace, or one the text does not name, keeps the
//! ordinary decision: the box could not work there either. The answer does
//! not depend on whether a folder exists.

use crate::parser_segments::{shell_tokens, split_execution_segments};
use crate::shell_structure::{extract_heredocs, mask_heredoc_bodies};
use crate::CanonicalCommandV1;
use std::path::{Component, Path, PathBuf};

#[path = "workspace_contained_entry_reach_groups.rs"]
mod groups;
#[path = "workspace_contained_entry_reach_launch.rs"]
mod launch;

/// A command naming more folders than this is not followed.
const MAX_FOLDERS: usize = 16;
/// Folders that hold sign-in material wherever they sit.
const CREDENTIAL_FOLDERS: [&str; 6] = [".aws", ".azure", ".docker", ".gnupg", ".kube", ".ssh"];
/// Words that open or join a compound command ahead of its program.
const KEYWORDS: [&str; 9] = [
    "!", "do", "elif", "else", "if", "then", "until", "while", "{",
];

/// A command that another program starts.
pub(super) struct Launched {
    pub(super) text: String,
    pub(super) folder: PathBuf,
}

/// Where a command reaches beyond what its segments show.
#[derive(Default)]
pub(super) struct Reach {
    /// Folders other than the call's own that a segment may run in.
    pub(super) folders: Vec<PathBuf>,
    /// Commands started by `xargs`, `find -exec`, `sh -c` and the like.
    pub(super) launched: Vec<Launched>,
}

struct Walk<'a> {
    workspace: &'a Path,
    root: PathBuf,
    home: Option<&'a Path>,
    /// Every folder the shell may have stood in.
    visited: Vec<PathBuf>,
    search_path_named: bool,
    reach: Reach,
}

/// The folders and launched commands of `model`, or `None` when one of them
/// leaves the workspace or cannot be told from the text.
pub(super) fn follow(
    model: &CanonicalCommandV1,
    workspace: &Path,
    home: Option<&Path>,
) -> Option<Reach> {
    let mut walk = Walk {
        workspace,
        root: workspace.canonicalize().ok()?,
        home,
        visited: vec![workspace.to_path_buf()],
        search_path_named: model
            .normalized_text
            .to_ascii_lowercase()
            .contains("cdpath"),
        reach: Reach::default(),
    };
    walk.run(model, workspace, 0)?;
    Some(walk.reach)
}

struct Part {
    words: Vec<String>,
    start: usize,
    end: usize,
}

/// The simple commands of `model`. A command the parser did not model, such as
/// one with `xargs` or `find -exec`, is split here the way the parser splits.
/// `None` when it cannot be split.
fn parts(model: &CanonicalCommandV1) -> Option<Vec<Part>> {
    if !model.segments.is_empty() {
        let part = |segment: &crate::CommandSegmentV1| Part {
            words: segment.tokens.clone(),
            start: segment.span.start,
            end: segment.span.end,
        };
        return Some(model.segments.iter().map(part).collect());
    }
    let read = unredirected(&readable(&model.normalized_text));
    let chars: Vec<char> = read.chars().collect();
    split_execution_segments(&read, false)
        .ok()?
        .into_iter()
        .map(|raw| {
            let text: String = chars.get(raw.start..raw.end)?.iter().collect();
            Some(Part {
                words: shell_tokens(&text, false).ok()?,
                start: raw.start,
                end: raw.end,
            })
        })
        .collect()
}

/// `text` without what the shell does not run: comments and data heredocs.
fn readable(text: &str) -> String {
    crate::shell_comment_lines::mask_comments(&without_data_heredocs(text))
}

/// The characters of `part` ahead of the command that runs in it: everything
/// up to its last `(` that only opens subshells or substitutions.
fn lead(text: &[char], part: &Part) -> usize {
    let own = text.get(part.start..part.end).unwrap_or_default();
    let mut lead = 0;
    for word in &part.words {
        if matches!(
            word.trim_start_matches(['(', '\\']),
            "cd" | "pushd" | "popd"
        ) {
            let spelled: Vec<char> = word.trim_start_matches('(').chars().collect();
            let found = own.windows(spelled.len()).position(|seen| seen == spelled);
            lead = found.unwrap_or_default();
            break;
        }
    }
    lead
}

/// `text` with the body of each heredoc blanked, unless a shell reads it: the
/// body of any other is data, not commands. The length is unchanged.
fn without_data_heredocs(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut data = extract_heredocs(text);
    data.retain(|heredoc| {
        let line: String = chars[..heredoc.declaration_end.min(chars.len())]
            .iter()
            .collect();
        let line = line.rsplit('\n').next().unwrap_or_default();
        !line
            .split(|c: char| c.is_whitespace() || "|&;()<>".contains(c))
            .map(crate::executable_basename)
            .any(|word| {
                matches!(
                    word,
                    "ash" | "bash" | "dash" | "sh" | "zsh" | "source" | "."
                )
            })
    });
    mask_heredoc_bodies(text, &data)
}

/// `text` with each unquoted redirection sign blanked, so the splitter reads
/// the target as one more operand. The length is unchanged.
fn unredirected(text: &str) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    let (mut quote, mut escaped) = (None, false);
    for at in 0..chars.len() {
        let c = chars[at];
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
        } else if c == '<' || c == '>' {
            chars[at] = ' ';
            // The `&` of `>&`, `<&` and `&>`.
            if at > 0 && chars[at - 1] == '&' && (at < 2 || chars[at - 2] != '&') {
                chars[at - 1] = ' ';
            }
            if chars.get(at + 1) == Some(&'&') || chars.get(at + 1) == Some(&'|') {
                chars[at + 1] = ' ';
            }
        }
    }
    chars.into_iter().collect()
}

fn merge(into: &mut Vec<PathBuf>, more: &[PathBuf]) {
    for folder in more {
        if !into.contains(folder) {
            into.push(folder.clone());
        }
    }
}

impl Walk<'_> {
    /// Follow the parts of `model`, run by a shell that starts in `start`.
    fn run(&mut self, model: &CanonicalCommandV1, start: &Path, depth: usize) -> Option<()> {
        // Where the shell may stand after the last part succeeded, and after
        // it failed. A `cd` moves only the first.
        let mut succeeded = vec![start.to_path_buf()];
        let mut failed: Vec<PathBuf> = Vec::new();
        let mut end = 0;
        let parts = parts(model)?;
        let text: Vec<char> = model.normalized_text.chars().collect();
        let between = |from: usize, to: usize| -> String {
            text.iter()
                .skip(from)
                .take(to.saturating_sub(from))
                .filter(|c| !matches!(c, '(' | ')'))
                .collect()
        };
        let mut groups = groups::Groups::read(&readable(&model.normalized_text));
        // A function moves the shell from wherever it is called.
        if groups.defines_function
            && parts.iter().any(|part| {
                let words: Vec<&str> = part.words.iter().map(String::as_str).collect();
                words
                    .iter()
                    .any(|word| matches!(*word, "cd" | "pushd" | "popd"))
            })
        {
            return None;
        }
        // Where each open subshell, and the current list, started.
        let mut subshells: Vec<Vec<PathBuf>> = Vec::new();
        let mut list_start = succeeded.clone();
        for (index, part) in parts.iter().enumerate() {
            let connector = between(end, part.start);
            end = part.end;
            let next = between(end, parts.get(index + 1).map_or(end, |part| part.start));
            // A `cd` may follow a `(` inside its own part.
            for open in groups.before(part.start + lead(&text, part)) {
                if open {
                    let mut here = succeeded.clone();
                    merge(&mut here, &failed);
                    subshells.push(here);
                } else if let Some(left) = subshells.pop() {
                    failed = left.clone();
                    succeeded = left;
                }
            }
            let (from, mut kept) = match connector.trim() {
                "&&" => (std::mem::take(&mut succeeded), std::mem::take(&mut failed)),
                "||" => (std::mem::take(&mut failed), std::mem::take(&mut succeeded)),
                _ => {
                    let mut all = std::mem::take(&mut succeeded);
                    merge(&mut all, &std::mem::take(&mut failed));
                    list_start = all.clone();
                    (all, Vec::new())
                }
            };
            let mut moved = self.segment(&part.words, &from, depth)?;
            // A pipe stage and a background job move only their own shell.
            let apart = |sign: &str| matches!(sign.trim(), "|" | "|&" | "&");
            if apart(&connector) || apart(&next) {
                if let Some(moved) = moved.as_mut() {
                    merge(moved, &from);
                }
            }
            match connector.trim() {
                "||" => {
                    succeeded = kept;
                    merge(&mut succeeded, moved.as_deref().unwrap_or(&from));
                    failed = from;
                }
                _ => {
                    succeeded = moved.unwrap_or_else(|| from.clone());
                    merge(&mut kept, &from);
                    failed = kept;
                }
            }
            // A background list runs apart from what follows it.
            if next.trim() == "&" {
                merge(&mut succeeded, &list_start);
            }
            if self.visited.len() > MAX_FOLDERS {
                return None;
            }
        }
        Some(())
    }

    /// Read one segment run from `from`, and the folders it leaves the shell
    /// in when it moves the shell.
    fn segment(
        &mut self,
        words: &[String],
        from: &[PathBuf],
        depth: usize,
    ) -> Option<Option<Vec<PathBuf>>> {
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let mut at = 0;
        while words.get(at).is_some_and(|word| {
            KEYWORDS.contains(word) || assignment(word) || word.chars().all(|c| c == '(')
        }) {
            at += 1;
        }
        let words = &words[at..];
        for folder in from {
            self.note(folder);
        }
        if words.is_empty() {
            return Some(None);
        }
        let mover = shell_move(words);
        if let Some(at) = mover {
            let verb = words[at].trim_start_matches(['(', '\\']);
            return self.moved(verb, &words[at + 1..], from).map(Some);
        }
        for folder in from {
            self.command(words, folder, depth)?;
        }
        Some(None)
    }

    fn note(&mut self, folder: &Path) {
        if folder != self.workspace && !self.reach.folders.iter().any(|seen| seen == folder) {
            self.reach.folders.push(folder.to_path_buf());
        }
    }

    /// The folders `cd`, `pushd` or `popd` may reach.
    fn moved(&mut self, verb: &str, rest: &[&str], from: &[PathBuf]) -> Option<Vec<PathBuf>> {
        let target = rest
            .iter()
            .map(|word| word.trim_end_matches(')'))
            .find(|word| {
                !matches!(*word, "--" | "-L" | "-P" | "-e" | "-@" | "") && !redirection(word)
            });
        let back = verb == "popd"
            || target == Some("-")
            || target.is_some_and(|word| {
                word.starts_with(['+', '-']) && word[1..].chars().all(|c| c.is_ascii_digit())
            });
        if back {
            // Only folders this command was seen in can be gone back to.
            return (self.visited.len() > 1).then(|| self.visited.clone());
        }
        let target = match target {
            Some(target) => target,
            None if verb == "cd" => "~",
            None => return (self.visited.len() > 1).then(|| self.visited.clone()),
        };
        if self.search_path_named && !target.starts_with(['/', '~', '.', '$']) {
            return None;
        }
        let mut reached = Vec::new();
        for folder in from {
            let next = self.resolve(folder, target)?;
            if !reached.contains(&next) {
                reached.push(next);
            }
        }
        merge(&mut self.visited, &reached);
        Some(reached)
    }

    /// The folder `target` names from `folder`, when it stays in the workspace.
    fn resolve(&self, folder: &Path, target: &str) -> Option<PathBuf> {
        let plain = self.spelled(folder, target)?;
        self.inside(&plain)?.then_some(plain)
    }

    /// The folder `target` names from `folder`, wherever it is.
    fn spelled(&self, folder: &Path, target: &str) -> Option<PathBuf> {
        let home_relative = ["~", "$HOME", "${HOME}"].iter().find_map(|prefix| {
            let rest = target.strip_prefix(prefix)?;
            (rest.is_empty() || rest.starts_with('/')).then(|| rest.trim_start_matches('/'))
        });
        let spelled = home_relative.unwrap_or(target);
        if spelled.contains(['$', '`', '*', '?', '[', '{', '~']) {
            return None;
        }
        let joined = match home_relative {
            Some(rest) => self.home?.join(rest),
            None => folder.join(target),
        };
        let mut plain = PathBuf::new();
        for part in joined.components() {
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

    /// Whether `plain` is in the workspace. A link can lead out of it, and a
    /// folder that is not there yet is judged by the nearest one that is.
    fn inside(&self, plain: &Path) -> Option<bool> {
        let mut there = plain;
        let real = loop {
            match there.canonicalize() {
                Ok(real) => break real.join(plain.strip_prefix(there).ok()?),
                Err(_) => there = there.parent()?,
            }
        };
        Some(real.starts_with(&self.root))
    }

    /// Whether `folder`, outside the workspace, holds the user's own files:
    /// a credential folder, the home folder or a hidden folder under it.
    fn private(&self, folder: &Path) -> bool {
        let user_owned = |folder: &Path| {
            let hidden = |path: &Path| {
                path.components()
                    .any(|part| part.as_os_str().to_string_lossy().starts_with('.'))
            };
            folder.components().any(|part| {
                let name = part.as_os_str().to_string_lossy().to_ascii_lowercase();
                CREDENTIAL_FOLDERS.contains(&name.as_str())
            }) || self
                .home
                .is_some_and(|home| folder == home || folder.strip_prefix(home).is_ok_and(hidden))
        };
        user_owned(folder) || folder.canonicalize().is_ok_and(|real| user_owned(&real))
    }
}

/// Where `words` names a `cd`, `pushd` or `popd` that moves this shell, also
/// behind `builtin`, `command` or `time`.
fn shell_move(words: &[&str]) -> Option<usize> {
    let mut at = 0;
    while words
        .get(at)
        .is_some_and(|word| matches!(*word, "builtin" | "command" | "noglob" | "time"))
    {
        at += 1;
        while words
            .get(at)
            .is_some_and(|word| matches!(*word, "-p" | "--"))
        {
            at += 1;
        }
    }
    let verb = words.get(at)?.trim_start_matches(['(', '\\']);
    matches!(verb, "cd" | "pushd" | "popd").then_some(at)
}

fn assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

fn redirection(word: &str) -> bool {
    word.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&')
        .starts_with(['<', '>'])
}
