//! Whether a command names a path the Windows box cannot move into its layer
//! (ADR 0031, section 3).
//!
//! The box runs on private copies of the live roots. A relative path resolves
//! in the copy; an absolute one still names the live root, where the box has
//! no grant. Such a command is not rewritten: it takes the route it takes
//! without a box. So does every command whose paths cannot be read here with
//! certainty.
//!
//! This decides a route, not a protection. A path that is missed meets no
//! grant in the box and fails there.

use crate::command_model::CanonicalCommand;

pub const BOX_PATH_OUTSIDE_LAYER: &str = "box_path_outside_layer";

/// Shells whose grammar is not read here.
const UNREAD_SHELLS: [&str; 4] = ["cmd", "powershell", "pwsh", "wsl"];

/// `roots` are the live roots and `cwd` the working directory, each absolute
/// with its long names. `None` means every path the text names stays in the
/// layer or lies outside every root.
pub fn box_path_outside_layer(
    command: &CanonicalCommand,
    roots: &[&str],
    cwd: &str,
    home: Option<&str>,
) -> Option<&'static str> {
    names_a_live_root(command, roots, cwd, home).then_some(BOX_PATH_OUTSIDE_LAYER)
}

fn names_a_live_root(
    command: &CanonicalCommand,
    roots: &[&str],
    cwd: &str,
    home: Option<&str>,
) -> bool {
    if command.confidence != "exact" || command.raw_text.contains("$'") {
        return true;
    }
    let Some(roots) = roots
        .iter()
        .map(|root| Root::read(root))
        .collect::<Option<Vec<_>>>()
    else {
        return true;
    };
    // How far the working directory is below its root.
    let Some(mut depth) = Root::read(cwd).and_then(|cwd| {
        roots
            .iter()
            .filter(|root| root.drive == cwd.drive && cwd.names.starts_with(&root.names))
            .map(|root| cwd.names.len() - root.names.len())
            .max()
    }) else {
        return true;
    };
    for segment in &command.segments {
        if segment.executable.as_deref().is_some_and(unread_shell) {
            return true;
        }
        let moves = matches!(segment.executable.as_deref(), Some("cd" | "pushd"));
        for token in &segment.tokens {
            let up = climbs(token);
            if up > depth || named(token, true, &roots, home) {
                return true;
            }
            if moves {
                depth -= up;
            }
        }
    }
    // Quoting removes backslashes from a token, and here-document bodies and
    // redirect targets are in no token, so the text is read as well.
    [&command.raw_text, &command.normalized_text]
        .into_iter()
        .any(|text| named(text, false, &roots, home))
        || command
            .raw_text
            .split(['<', '>'])
            .skip(1)
            .any(|target| climbs(target.split_whitespace().next().unwrap_or("")) > depth)
}

fn unread_shell(executable: &str) -> bool {
    let name = executable
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_lowercase();
    UNREAD_SHELLS.contains(&name.strip_suffix(".exe").unwrap_or(&name))
}

/// A path root as its drive letter and lowercase names.
struct Root {
    drive: char,
    names: Vec<String>,
}

impl Root {
    /// `None` for a root that is not on a drive letter: its other spellings
    /// are not known here.
    fn read(path: &str) -> Option<Root> {
        let path = slashes(path);
        let path = path.strip_prefix("//?/").unwrap_or(&path);
        let (drive, rest) = path.split_once(":/")?;
        let mut letters = drive.chars();
        let drive = letters.next().filter(char::is_ascii_lowercase)?;
        let names: Vec<String> = rest
            .split('/')
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect();
        let plain = letters.next().is_none() && names.iter().all(|name| name != "..");
        plain.then_some(Root { drive, names })
    }
}

fn slashes(text: &str) -> String {
    text.replace('\\', "/").to_lowercase()
}

/// How many directories above its start a relative path reaches.
fn climbs(token: &str) -> usize {
    let token = slashes(token.trim_matches(['"', '\'']));
    let (mut depth, mut lowest) = (0isize, 0isize);
    for (index, name) in token.split('/').enumerate() {
        // `--out=../x` and `-I../x`, but not the revision range `main..`.
        let attached =
            index == 0 && name.ends_with("..") && (name.starts_with('-') || name.contains('='));
        match name {
            "" | "." => {}
            _ if name == ".." || attached => depth -= 1,
            _ if index == 0 && name.starts_with('-') => {}
            _ => depth += 1,
        }
        lowest = lowest.min(depth);
    }
    lowest.unsigned_abs()
}

/// Whether `text` names a live root, something in one, a directory above
/// one, or an absolute path that cannot be told apart from those. `token`
/// says the text is one word, so a space does not end a path in it.
fn named(text: &str, token: bool, roots: &[Root], home: Option<&str>) -> bool {
    let mut text = slashes(text);
    if ["~", "$home", "${home}", "$userprofile", "${userprofile}"]
        .iter()
        .any(|name| text.contains(name))
    {
        let Some(home) = home.map(slashes) else {
            return true;
        };
        for name in ["$home", "${home}", "$userprofile", "${userprofile}"] {
            text = text.replace(name, &home);
        }
        text = expand_tilde(&text, &home);
    }
    if network_or_device(&text) || (token && text == "/") {
        return true;
    }
    while text.contains("//") || text.contains("/./") {
        text = text.replace("//", "/").replace("/./", "/");
    }
    roots.iter().any(|root| {
        let drive = root.drive;
        [
            format!("{drive}:"),
            format!("{drive}$/"),
            format!("/{drive}/"),
        ]
        .iter()
        .any(|prefix| {
            text.match_indices(prefix.as_str())
                .any(|(at, _)| reaches(&text, at, prefix, token, root))
        }) || (token && text == format!("/{drive}"))
    })
}

fn expand_tilde(text: &str, home: &str) -> String {
    let mut expanded = String::with_capacity(text.len());
    let mut before = None;
    let mut rest = text.chars().peekable();
    while let Some(letter) = rest.next() {
        let starts = before.is_none_or(|before: char| !in_name(before) && before != '/');
        let whole = rest.peek().is_none_or(|next| !in_name(*next));
        match letter == '~' && starts && whole {
            true => expanded.push_str(home),
            false => expanded.push(letter),
        }
        before = Some(letter);
    }
    expanded
}

fn in_name(letter: char) -> bool {
    letter.is_alphanumeric() || matches!(letter, '_' | '-' | '.' | '~' | '+')
}

/// `//host/share`, `//?/…` or `//./…` where a word can start. A URL has a
/// colon in front.
fn network_or_device(text: &str) -> bool {
    text.match_indices("//").any(|(at, _)| {
        let before = text[..at].chars().next_back();
        if before.is_some_and(|before| in_name(before) || matches!(before, ':' | '/')) {
            return false;
        }
        let rest = text[at..].trim_start_matches('/');
        rest.split_once('/').is_some_and(|(host, share)| {
            !host.is_empty()
                && !host.contains(char::is_whitespace)
                && share
                    .chars()
                    .next()
                    .is_some_and(|next| !next.is_whitespace())
        })
    })
}

/// Reads the path at `at` name by name against one root.
fn reaches(text: &str, at: usize, prefix: &str, token: bool, root: &Root) -> bool {
    // `-IC:/…` names a drive after a letter; `src/c/…` and `-c:v` do not.
    let starts = !text[..at].chars().next_back().is_some_and(in_name);
    let mut rest = &text[at + prefix.len()..];
    if prefix.ends_with(':') {
        match rest.strip_prefix('/') {
            Some(below) => rest = below,
            // `c:name` is relative to a directory only the drive knows.
            None => return starts,
        }
    }
    let end = match token {
        true => rest.len(),
        false => rest
            .find(|letter: char| letter.is_whitespace() || matches!(letter, '"' | '\''))
            .unwrap_or(rest.len()),
    };
    if unclear(&rest[..end]) {
        return true;
    }
    for (index, name) in root.names.iter().enumerate() {
        let ends = rest.chars().next().is_none_or(|next| {
            !in_name(next) && !matches!(next, '$' | '*' | '?' | '[' | '{' | '`')
        });
        if ends {
            // A directory above the root.
            return starts || index > 0;
        }
        let next = rest.split('/').next().unwrap_or("");
        if next.contains(['$', '*', '?', '[', '{', '`']) || short(name) {
            return true;
        }
        let Some(below) = rest.strip_prefix(name.as_str()) else {
            return false;
        };
        // Windows drops dots and spaces at the end of a name.
        let below = below.trim_start_matches('.');
        match below.chars().next() {
            Some('/') => rest = &below[1..],
            Some(next) if in_name(next) => return false,
            Some(' ') if token && below.trim_start().starts_with(in_name) => return false,
            _ => rest = below.trim_start().trim_start_matches('/'),
        }
    }
    true
}

/// `..` in an absolute path, or a short name that stands for a longer one.
fn unclear(path: &str) -> bool {
    path.split('/').any(|name| name == ".." || short(name))
}

fn short(name: &str) -> bool {
    name.split('~')
        .skip(1)
        .any(|tail| tail.starts_with(|digit: char| digit.is_ascii_digit()))
}
