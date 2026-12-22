//! The one command making a rename the note lists whole: from the project
//! root, a `sed` rewrite of each file holding the old name, then its tests.
//! Codex makes edits with apply_patch and is told to, so it never ran that
//! command; it gets the same rename as a patch it can apply as it stands.
use super::super::super::ending::WHOLE_RENAME;
use super::super::{Asked, Entry, File, Kind};
use std::path::Path;

/// Most changed lines a patch shows; a longer one costs more on every later
/// request than the search it saves.
const MAX_PATCH_LINES: usize = 40;

/// A rename one command makes: every file holding the old name, from a
/// list that is complete, and the test files among them.
#[derive(Clone)]
pub(in super::super) struct Rewrite {
    old: String,
    new: String,
    files: Vec<String>,
    tests: Vec<String>,
    /// Each file's lines holding the old name as a word, as they are now.
    lines: Vec<(String, Vec<String>)>,
    /// A holder is a file Guard keeps out of the context: a patch would
    /// show its text, so there is none.
    withheld: bool,
}

impl Rewrite {
    /// The rewrite of `old` in `holders`, the files holding it, when it
    /// changes exactly the lines the list names. None when a changelog holds
    /// it, since a released entry keeps the name it shipped with, or when a
    /// line holds it where the list and `sed` read words apart. Holders from
    /// `read` on are files Guard keeps out of the context.
    pub(super) fn new(old: &str, new: &str, holders: &[&File], read: usize) -> Option<Self> {
        let apart = |file: &&File| {
            file.kind == Kind::Changelog || !(file.lines.iter()).all(|line| alone(line, old))
        };
        if holders.iter().any(apart) {
            return None;
        }
        Some(Self {
            old: old.to_owned(),
            new: new.to_owned(),
            files: holders.iter().map(|file| file.path.to_owned()).collect(),
            tests: (holders.iter())
                .filter(|file| file.kind == Kind::Test && runnable(file.path))
                .map(|file| file.path.to_owned())
                .collect(),
            lines: (holders.iter())
                .map(|file| {
                    let held = (file.lines.iter()).filter(|line| swap(line, old, new).is_some());
                    let held = held.map(|line| (*line).to_owned()).collect();
                    (file.path.to_owned(), held)
                })
                .collect(),
            withheld: holders.len() > read,
        })
    }

    /// The rename as one apply_patch patch: each line holding the old name,
    /// then the same line with the new name. None when it would be long.
    /// Codex reads its paths from the folder it works in, `within` the root.
    fn patch(&self, within: &Path) -> Option<String> {
        let count: usize = self.lines.iter().map(|(_, lines)| lines.len()).sum();
        if self.withheld || count == 0 || count > MAX_PATCH_LINES {
            return None;
        }
        let mut patch = String::from("*** Begin Patch\n");
        for (path, lines) in &self.lines {
            patch.push_str(&format!("*** Update File: {}\n", from(within, path)?));
            for line in lines {
                let renamed = swap(line, &self.old, &self.new)?;
                patch.push_str(&format!("@@\n-{line}\n+{renamed}\n"));
            }
        }
        patch.push_str("*** End Patch");
        Some(patch)
    }

    /// The note's block: a title and the command, which goes to `root`,
    /// writes the new name for each whole-word old one in those files and
    /// then runs their tests, or the tests the map lists when none of them
    /// is a test. None on Windows, where the shell may lack `sed`, or for a
    /// name or path a shell would read as more than itself.
    pub(in super::super) fn block(
        &self,
        listed: &[Entry],
        asked: &Asked,
    ) -> Option<(String, String)> {
        let root = quoted(&asked.root)?;
        if cfg!(windows) || !([&self.old, &self.new].iter()).all(|name| plain_name(name)) {
            return None;
        }
        // The map's test lines start with their file: "tests/test_a.py: 3 related tests".
        let listed = (listed.iter())
            .filter_map(|entry| entry.text.lines().next()?.split_once(": "))
            .map(|(path, _)| path)
            .filter(|path| runnable(path));
        let tests: Vec<&str> = if self.tests.is_empty() {
            listed.collect()
        } else {
            self.tests.iter().map(String::as_str).collect()
        };
        if !(self
            .files
            .iter()
            .map(String::as_str)
            .chain(tests.iter().copied()))
        .all(plain_path)
        {
            return None;
        }
        let run = !tests.is_empty() && tests.iter().all(|path| path.ends_with(".py"));
        // A patch too long to show still leaves the command: Codex, given
        // neither, edited the lines it was shown by hand and stopped early.
        if let Some((within, patch)) =
            (asked.patches.as_ref()).and_then(|within| Some((within, self.patch(within)?)))
        {
            // Tests run from the root, where their imports resolve as at the root.
            let cd = if within.as_os_str().is_empty() {
                String::new()
            } else {
                format!("cd {root} && ")
            };
            let then = if run {
                format!(", then run `{cd}python -m pytest -q {}`", tests.join(" "))
            } else {
                String::new()
            };
            let from = if within.as_os_str().is_empty() {
                "the project root"
            } else {
                "your working folder"
            };
            let title = format!(
                "This patch makes the whole rename: each line holding `{}` as a whole word, in \
every file holding it, with `{}` in its place; paths are from {from}. Pass it to \
apply_patch as it stands instead of searching or opening the files{then}:",
                self.old, self.new
            );
            return Some((title, patch));
        }
        // A word as the lists read one: `-` and `_` join, so `x-old` is not `old`.
        let (old, new) = (&self.old, &self.new);
        let mut line = format!("cd {root} && {} {}", sed(old, new), self.files.join(" "));
        if run {
            line.push_str(&format!(" && python -m pytest -q {}", tests.join(" ")));
        }
        let then = if run {
            ", then runs the tests named in it"
        } else {
            ""
        };
        let title = format!(
            "{WHOLE_RENAME}: it writes `{new}` in place of every `{old}` \
written as a whole word, in each file holding it{then}. Run it instead of opening and editing \
each file, then check its output:"
        );
        Some((title, line))
    }
}

/// The `sed` edit writing `new` for each whole-word `old` in place. Guard
/// reads `sed` substitutions over named files without a sandbox, where an
/// inline `perl` script has to be contained or reviewed. The expression runs
/// twice: a match takes the character after the name, so in `old(old)` the
/// first pass cannot see the second name's start.
pub(in super::super) fn sed(old: &str, new: &str) -> String {
    let in_place = if bsd_sed() { "sed -i ''" } else { "sed -i" };
    let edit = format!("'s/(^|[^[:alnum:]_-]){old}([^[:alnum:]_-]|$)/\\1{new}\\2/g'");
    format!("{in_place} -E -e {edit} -e {edit}")
}

/// Whether the `sed` a shell runs here is the macOS one, which needs an
/// empty backup suffix that GNU `sed` reads as a file: on macOS, unless a
/// `sed` outside `/usr/bin` comes first on PATH, as a GNU one installed
/// over it does.
fn bsd_sed() -> bool {
    let path = std::env::var_os("PATH").unwrap_or_default();
    cfg!(target_os = "macos")
        && (std::env::split_paths(&path).find(|dir| dir.join("sed").is_file()))
            .is_none_or(|dir| dir == Path::new("/usr/bin"))
}

/// Whether each `name` in `line` stands alone the same way for the list and
/// for `sed`, which reads a file's bytes: no letter past ASCII touches it,
/// which the list reads as part of a name and `sed` as a break, and no
/// string part before it builds a longer name, as `f"{prefix}_evict"` or
/// `prefix + "_evict"` do.
fn alone(line: &str, name: &str) -> bool {
    let quote = |c: char| matches!(c, '"' | '\'' | '`');
    (line.match_indices(name)).all(|(at, _)| {
        let before = line[..at].chars().next_back();
        let after = line[at + name.len()..].chars().next();
        let joined = before.is_some_and(quote) && line[..at - 1].trim_end().ends_with('+');
        !([before, after].iter()).any(|c| c.is_some_and(|c| !c.is_ascii()))
            && before != Some('}')
            && !joined
            // `.. _cache algorithm:` is a link label `sed` would rewrite.
            && line[..at].trim() != ".."
    })
}

/// `line` with `new` for each `old` written as a word the way the `sed`
/// command reads one (no letter, digit, `_` or `-` either side), or None
/// when the line holds no such word.
fn swap(line: &str, old: &str, new: &str) -> Option<String> {
    let word =
        |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    let (mut out, mut from, mut hit) = (String::new(), 0, false);
    for (at, _) in line.match_indices(old) {
        let after = at + old.len();
        if at < from || word(line[..at].chars().next_back()) || word(line[after..].chars().next()) {
            continue;
        }
        out.push_str(&line[from..at]);
        out.push_str(new);
        (from, hit) = (after, true);
    }
    out.push_str(&line[from..]);
    hit.then_some(out)
}

/// Whether `path` is a file pytest collects tests from, not a helper beside
/// them such as `tests/support.py` or `conftest.py`.
fn runnable(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let stem = name.strip_suffix(".py").unwrap_or(name);
    stem.starts_with("test_") || stem.ends_with("_test")
}

/// `root` in single quotes, or None when it holds a quote or a control
/// character, which a shell would read as more than the path.
fn quoted(root: &Path) -> Option<String> {
    let root = root.to_str()?;
    let plain = !root.is_empty() && !root.chars().any(|c| c == '\'' || c.is_control());
    plain.then(|| format!("'{root}'"))
}

/// The folder Codex works in, `cwd`, from the project `root` (empty at it),
/// or None when it is not inside it as written.
pub(in super::super) fn within(cwd: &Path, root: &Path) -> Option<std::path::PathBuf> {
    let cwd = std::fs::canonicalize(cwd).ok()?;
    let root = std::fs::canonicalize(root).ok()?;
    Some(cwd.strip_prefix(root).ok()?.to_path_buf())
}

/// `path`, from the project root, as read from the folder `within` it: a
/// file in that folder loses its prefix, any other gains one `../` per
/// level. None for a folder written with anything but plain parts.
fn from(within: &Path, path: &str) -> Option<String> {
    let mut parts = Vec::new();
    for part in within.components() {
        match part {
            std::path::Component::Normal(part) => parts.push(part.to_str()?),
            _ => return None,
        }
    }
    let path: Vec<&str> = path.split('/').collect();
    let folders = &path[..path.len() - 1];
    let shared = (parts.iter().zip(folders))
        .take_while(|(a, b)| a == b)
        .count();
    let up = "../".repeat(parts.len() - shared);
    Some(format!("{up}{}", path[shared..].join("/")))
}

fn plain_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn plain_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('-')
        && (path.chars()).all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-'))
}
