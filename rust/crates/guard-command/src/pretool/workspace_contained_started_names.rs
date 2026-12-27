//! How a program and its options are spelled, read once for every screen that
//! judges a command by its program.

use crate::pretool::executable_basename;

/// GNU tools that Homebrew installs beside the system's own, with a `g` ahead.
const PREFIXED: &[&str] = &[
    "gcp",
    "gdd",
    "genv",
    "gfind",
    "ginstall",
    "gln",
    "gmv",
    "gnice",
    "gnohup",
    "grm",
    "grmdir",
    "gsed",
    "gshred",
    "gshuf",
    "gsort",
    "gstdbuf",
    "gtar",
    "gtee",
    "gtimeout",
    "gtruncate",
    "gunlink",
    "gxargs",
];

/// The program `word` names: its base name without the prefix or the family
/// name it is installed under. The usual macOS filesystem ignores case, so the
/// name does there as well.
pub(in crate::pretool) fn plain_name(word: &str) -> String {
    let name = executable_basename(word.trim_start_matches('('));
    let name = if cfg!(target_os = "macos") {
        name.to_ascii_lowercase()
    } else {
        name.to_owned()
    };
    match name.as_str() {
        "bsdtar" => "tar".to_owned(),
        prefixed if PREFIXED.contains(&prefixed) => prefixed[1..].to_owned(),
        _ => name,
    }
}

/// Whether `word` is the option `long`, in full or cut short as GNU tools and
/// Git both take it, with or without a value after `=`.
pub(in crate::pretool) fn cut_short(word: &str, long: &str) -> bool {
    let name = word.split_once('=').map_or(word, |(name, _)| name);
    name.len() > 2 && name.starts_with("--") && long.starts_with(name)
}

/// The files `name` edits in place, or `None` when it is not told to.
pub(in crate::pretool) fn edited_in_place<'a>(
    name: &str,
    arguments: &[&'a str],
) -> Option<Vec<&'a str>> {
    let (script, value) = match name {
        "sed" => ("ef", "l"),
        "perl" => ("eE", "0CDFIMVlmx"),
        "ruby" => ("e", "0CEFIKTWrx"),
        _ => return None,
    };
    let (mut in_place, mut scripted, mut operands) = (false, false, Vec::new());
    let mut words = arguments.iter().copied();
    while let Some(word) = words.next() {
        if word.starts_with("--") {
            in_place |= name == "sed" && cut_short(word, "--in-place");
            if name == "sed" && (cut_short(word, "--expression") || cut_short(word, "--file")) {
                scripted = true;
                if !word.contains('=') {
                    words.next();
                }
            }
        } else if let Some(cluster) = word.strip_prefix('-').filter(|rest| !rest.is_empty()) {
            for (at, letter) in cluster.char_indices() {
                // What follows is the backup suffix.
                if letter == 'i' || (letter == 'I' && name == "sed") {
                    in_place = true;
                    break;
                }
                // What follows, or the next word, is the script.
                if script.contains(letter) {
                    scripted = true;
                    if at + 1 == cluster.len() {
                        words.next();
                    }
                    break;
                }
                // `-l 80` and `-r json` take the next word. Perl's never do.
                if value.contains(letter) {
                    let apart = at + 1 == cluster.len() && "lr".contains(letter);
                    if apart && name != "perl" {
                        words.next();
                    }
                    if name != "perl" || !"0l".contains(letter) {
                        break;
                    }
                }
            }
        } else if !word.trim_matches(['"', '\'']).is_empty() {
            operands.push(word);
        }
    }
    let first = usize::from(!scripted && !operands.is_empty());
    in_place.then(|| operands.split_off(first))
}
