//! What an archive program would write over or take away (D5). An extraction
//! names its files only inside the archive, so one into a folder that already
//! holds something cannot be told. `None` means just that.

use super::super::super::started::names::cut_short;
use super::outputs::values;
use super::paths::unquoted;
use std::path::PathBuf;

/// Programs that put a packed or unpacked file in the place of each one named.
const PACKERS: &[&str] = &[
    "brotli",
    "bunzip2",
    "bzip2",
    "compress",
    "gunzip",
    "gzip",
    "lz4",
    "lzip",
    "lzma",
    "lzop",
    "pbzip2",
    "pigz",
    "uncompress",
    "unlz4",
    "unlzma",
    "unpigz",
    "unxz",
    "unzstd",
    "xz",
    "zstd",
];

/// Whether `name` writes files its arguments alone do not name.
pub(super) fn archives(name: &str) -> bool {
    matches!(
        name,
        "7z" | "7za" | "7zz" | "cpio" | "ditto" | "pax" | "tar" | "unzip" | "zip"
    ) || PACKERS.contains(&name)
}

pub(super) fn lost(
    name: &str,
    arguments: &[&str],
    operands: &[&str],
    folders: &[PathBuf],
) -> Option<Vec<String>> {
    let occupied = |directory: &str| {
        folders.iter().any(|folder| {
            folder
                .join(unquoted(directory))
                .read_dir()
                .is_ok_and(|mut entries| entries.next().is_some())
        })
    };
    let has = |long: &str| arguments.iter().any(|word| cut_short(word, long));
    // The letters of the short options, one word after another.
    let letters: String = arguments
        .iter()
        .filter(|word| word.starts_with('-') && !word.starts_with("--"))
        .map(|word| &word[1..])
        .collect();
    let verb = operands.first().copied().unwrap_or_default();
    let last = operands.last().copied().unwrap_or(".");
    let mut lost: Vec<&str> = Vec::new();
    // The folder an extraction fills.
    let mut fills: Vec<&str> = Vec::new();
    match name {
        "tar" => {
            let call = Tar::read(arguments);
            let does = |letter: char, long: &str| call.mode.contains(letter) || has(long);
            if has("--remove-files") {
                return None;
            }
            if does('x', "--extract") || has("--get") {
                if !does('O', "--to-stdout") {
                    if call.folders.iter().any(|folder| occupied(folder)) {
                        return None;
                    }
                    if call.starts_here || call.folders.is_empty() {
                        fills.push(".");
                    }
                }
            } else if does('c', "--create")
                || does('r', "--append")
                || does('u', "--update")
                || does('A', "--concatenate")
                || has("--catenate")
                || arguments.contains(&"--delete")
            {
                lost = call.files;
            }
        }
        "unzip" => {
            let reads = ["-p", "-l", "-t", "-v", "-Z"];
            if !reads.iter().any(|read| arguments.contains(read)) {
                fills = values(arguments, "-d", "-d");
                fills.truncate(1);
                if fills.is_empty() {
                    fills.push(".");
                }
            }
        }
        "zip" => {
            // `-m` takes each file away once it is in the archive.
            let moves = |word: &&str| {
                let cluster = word.strip_prefix('-').filter(|rest| !rest.starts_with('-'));
                cluster.is_some_and(|cluster| {
                    let own = cluster
                        .split(['O', 'P', 'b', 'i', 'n', 's', 't', 'x'])
                        .next();
                    own.is_some_and(|own| own.contains('m'))
                })
            };
            if has("--move") || arguments.iter().any(moves) {
                return None;
            }
            if arguments.contains(&"-d") || has("--delete") {
                lost.push(verb);
            }
            lost.extend(values(arguments, "-O", "--output-file"));
        }
        "cpio" => {
            if letters.contains('p') || has("--pass-through") {
                fills.push(last);
            } else if (letters.contains('i') || has("--extract"))
                && !(letters.contains('t') || has("--list") || has("--to-stdout"))
            {
                fills = values(arguments, "-D", "--directory");
                if fills.is_empty() {
                    fills.push(".");
                }
            } else if letters.contains('o') || has("--create") {
                lost = values(arguments, "-O", "--file");
                lost.extend(values(arguments, "-F", "--file"));
            }
        }
        "7z" | "7za" | "7zz" => {
            if arguments.contains(&"-sdel") {
                return None;
            }
            match verb {
                "x" | "e" if !arguments.contains(&"-so") => {
                    fills.extend(arguments.iter().filter_map(|word| word.strip_prefix("-o")));
                    if fills.is_empty() {
                        fills.push(".");
                    }
                }
                "d" | "rn" => lost.extend(operands.get(1)),
                _ => {}
            }
        }
        "ditto" if operands.len() > 1 => {
            fills.push(last);
            lost.push(last);
            // A folder that is there is judged by what it holds.
            if folders.iter().any(|at| at.join(unquoted(last)).is_dir()) {
                lost.clear();
            }
        }
        "pax" => {
            let (reads, writes) = (letters.contains('r'), letters.contains('w'));
            if reads {
                fills.push(if writes { last } else { "." });
            } else if writes {
                lost = values(arguments, "-f", "-f");
                lost.extend(clustered(arguments, 'f'));
            }
        }
        // Only a forced run writes over what is there: without a terminal to
        // ask on, the others leave it and keep the file they were given.
        name if PACKERS.contains(&name) => {
            if !writes_over(arguments) {
                return Some(Vec::new());
            }
            return Some(operands.iter().map(|word| (*word).to_owned()).collect());
        }
        _ => {}
    }
    if fills.into_iter().any(occupied) {
        return None;
    }
    Some(lost.into_iter().map(str::to_owned).collect())
}

/// Whether `name`, given names it is not shown here, would write packed files
/// over ones that are there.
pub(in crate::pretool) fn packs_over(name: &str, arguments: &[&str]) -> bool {
    PACKERS.contains(&name) && writes_over(arguments)
}

/// Whether a packer with these options is forced, and writes files at all.
fn writes_over(arguments: &[&str]) -> bool {
    let has = |long: &str| arguments.iter().any(|word| cut_short(word, long));
    // What follows one of these letters is its value: `-Flzma`.
    let own: String = arguments
        .iter()
        .filter(|word| word.starts_with('-') && !word.starts_with("--"))
        .filter_map(|word| {
            word[1..]
                .split(['B', 'C', 'D', 'F', 'M', 'S', 'T', 'o', 'p'])
                .next()
        })
        .collect();
    let shows = own.contains(['c', 'l', 't'])
        || ["--stdout", "--to-stdout", "--list", "--test"]
            .iter()
            .any(|long| has(long));
    (own.contains('f') || has("--force")) && !shows
}

/// The next word after a cluster of letters that ends in `letter`.
fn clustered<'a>(arguments: &[&'a str], letter: char) -> Vec<&'a str> {
    let pairs = arguments.windows(2);
    pairs
        .filter(|pair| {
            pair[0].len() > 2
                && pair[0].starts_with('-')
                && !pair[0].starts_with("--")
                && pair[0].ends_with(letter)
        })
        .map(|pair| pair[1])
        .collect()
}

/// A `tar` call: `tar czf out.tgz src`, `tar -C src -czfout.tgz .` and the
/// long options say the same.
#[derive(Default)]
struct Tar<'a> {
    /// Every letter given, without the values between them.
    mode: String,
    files: Vec<&'a str>,
    /// The folders it moves to, each as named and as reached from the last.
    folders: Vec<String>,
    /// Whether it names a member ahead of the first of them.
    starts_here: bool,
}

impl<'a> Tar<'a> {
    fn read(arguments: &[&'a str]) -> Self {
        const TAKES_VALUE: &str = "CFITVXbfg";
        let mut call = Self::default();
        let mut words = arguments.iter().copied();
        let (mut first, mut valued) = (true, false);
        while let Some(word) = words.next() {
            let old_style = std::mem::take(&mut first) && !word.starts_with('-');
            let value_of_long = std::mem::take(&mut valued);
            if word.starts_with("--") {
                valued = !word.contains('=');
                let into = [("--file", true), ("--directory", false)]
                    .into_iter()
                    .find(|(long, _)| cut_short(word, long));
                if let Some((_, file)) = into {
                    let value = word.split_once('=').map(|(_, value)| value);
                    call.name(if file { 'f' } else { 'C' }, value.or_else(|| words.next()));
                    valued = false;
                }
                continue;
            }
            let Some(cluster) = word.strip_prefix('-').or(old_style.then_some(word)) else {
                call.starts_here |= call.folders.is_empty() && !value_of_long;
                continue;
            };
            for (at, letter) in cluster.char_indices() {
                call.mode.push(letter);
                if !TAKES_VALUE.contains(letter) {
                    continue;
                }
                let attached = &cluster[at + 1..];
                // Without a dash each value is a word of its own.
                if old_style || attached.is_empty() {
                    call.name(letter, words.next());
                } else {
                    call.name(letter, Some(attached));
                    break;
                }
            }
        }
        call
    }

    fn name(&mut self, letter: char, value: Option<&'a str>) {
        match letter {
            'f' => self.files.extend(value),
            'C' => {
                let Some(folder) = value else { return };
                if let Some(last) = self.folders.last() {
                    self.folders.push(format!("{}/{folder}", unquoted(last)));
                }
                self.folders.insert(0, folder.to_owned());
            }
            _ => {}
        }
    }
}
