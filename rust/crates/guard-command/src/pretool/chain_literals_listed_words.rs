//! The words of a listing and of the chain that reads what it found.

use super::super::super::lex::{self, Token};
use super::names::patterned;
use super::{fanout, Listing};

/// Programs that write nothing whatever their operands are, given the option
/// checks in [`only_reads`].
const QUIET: &str = "[ basename cat cut date dirname echo false find git grep head jq ls nl od \
    printf pwd rg sed sort stat tail test tr true uniq wc";
/// Git commands that only print. `status` and `diff` may refresh the file
/// times cached in `.git/index`, which changes no name a listing prints and no
/// text a reader reads.
const GIT_READS: &str = "blame diff grep log ls-files rev-parse show status";

/// The pattern a stand-in search looks for. A search of a folder holding an
/// environment file is allowed when its pattern is not in that file, so the
/// stand-in has to match every line: a reader shows the file whole.
const EVERY_LINE: &str = ".";

fn listed(list: &str, word: &str) -> bool {
    list.split_ascii_whitespace().any(|entry| entry == word)
}

/// Whether a command only reads and prints. What it reads is judged with the
/// rest of the chain; this says that nothing under a checked folder changes.
pub(super) fn only_reads(words: &[String]) -> bool {
    let Some((program, rest)) = words.split_first() else {
        return false;
    };
    if words.iter().any(|word| redirects(word)) {
        return false;
    }
    let rest: Vec<String> = rest
        .iter()
        .filter(|word| !quiet_redirect(word))
        .map(|word| unquoted(word))
        .collect();
    // `D=src`, a literal the assignment reader wrote into the listing.
    if rest.is_empty()
        && program.split_once('=').is_some_and(|(name, value)| {
            super::super::assigned::plain_name(name)
                && super::super::super::start::literal(&unquoted(value))
        })
    {
        return true;
    }
    let mut options = rest.iter().filter(|word| word.starts_with('-'));
    listed(QUIET, program)
        && match program.as_str() {
            "sed" => {
                options.all(|word| listed("-n -E -r -nE -En -nr", word))
                    && rest
                        .iter()
                        .find(|word| !word.starts_with('-'))
                        .is_some_and(|script| prints_lines(script))
            }
            // `--pre` and `-z` run another program on each file.
            "rg" => !options.any(|word| {
                ["--pre", "--search-zip", "--hostname-bin"]
                    .iter()
                    .any(|name| word.starts_with(name))
                    || (!word.starts_with("--") && word.contains('z'))
            }),
            "date" => !options.any(|word| word.starts_with("-s") || word.starts_with("--s")),
            "sort" => !options.any(|word| {
                word.starts_with("--o") || (!word.starts_with("--") && word.contains('o'))
            }),
            "find" => options.all(|word| {
                listed(
                    "-a -and -iname -ipath -maxdepth -mindepth -name -not -o -path -print \
                     -prune -type",
                    word,
                )
            }),
            "uniq" => rest.iter().all(|word| word.starts_with('-')),
            "git" => {
                rest.first().is_some_and(|verb| listed(GIT_READS, verb))
                    // `ls-files -o` lists the untracked files.
                    && (rest[0] == "ls-files"
                        || !options.any(|word| {
                            word.as_str() != "--oneline"
                                && ["--o", "-o", "-O"]
                                    .iter()
                                    .any(|name| word.starts_with(name))
                        }))
            }
            _ => true,
        }
}

/// Whether every command a substitution runs only reads and prints. One that
/// holds a substitution of its own is not read.
pub(super) fn body_only_reads(body: &str) -> bool {
    let chars: Vec<char> = body.chars().collect();
    lex::tokenize_ordered(&chars)
        .and_then(|tokens| lex::items(&tokens))
        .is_some_and(|items| {
            items.iter().flat_map(|(stages, _)| stages).all(|stage| {
                let words: Vec<String> = stage
                    .iter()
                    .map(|&(from, to)| chars[from..to].iter().collect())
                    .collect();
                only_reads(&words)
            })
        })
}

/// Whether a sed script only picks or rewrites the lines it prints: `1,20p`,
/// `/name/p` or `s/a/b/g`. A `w` command writes a file and an `e` runs one, so
/// a script with room for either is not read.
fn prints_lines(script: &str) -> bool {
    if script.contains(['\\', '\n', '{']) {
        return false;
    }
    if script
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, ',' | ';' | ' ' | '$' | '=' | 'p' | 'd' | 'q'))
    {
        return true;
    }
    let mut chars = script.chars();
    let (delimiter, parts) = match (chars.next(), chars.next()) {
        (Some('/'), _) => ('/', 3),
        (Some('s'), Some(delimiter)) if delimiter.is_ascii_punctuation() => (delimiter, 4),
        _ => return false,
    };
    let split: Vec<&str> = script.split(delimiter).collect();
    split.len() == parts
        && split.last().is_some_and(|flags| {
            flags
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, 'g' | 'p' | 'I' | 'd'))
        })
}

/// Whether a word redirects to anything but the null device or a stream.
fn redirects(word: &str) -> bool {
    if quiet_redirect(word) {
        return false;
    }
    let (mut single, mut double, mut escaped) = (false, false, false);
    for character in word.chars() {
        match character {
            _ if escaped => escaped = false,
            '\\' if !single => escaped = true,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '<' | '>' if !single && !double => return true,
            _ => {}
        }
    }
    false
}

fn quiet_redirect(word: &str) -> bool {
    listed("2>/dev/null >/dev/null &>/dev/null 2>&1", word)
}

/// A word as the shell hands it over. A quote inside the other kind of quotes
/// is part of the word, so `'a"b'` is `a"b`.
pub(super) fn unquoted(word: &str) -> String {
    let mut built = String::with_capacity(word.len());
    let mut quote = None;
    let mut chars = word.chars().peekable();
    while let Some(character) = chars.next() {
        match (quote, character) {
            (Some(open), _) if open == character => quote = None,
            (None, '\'' | '"') => quote = Some(character),
            (None, '\\') => built.extend(chars.next()),
            // Between double quotes a backslash escapes only these.
            (Some('"'), '\\') if matches!(chars.peek(), Some('$' | '`' | '"' | '\\')) => {
                built.extend(chars.next());
            }
            _ => built.push(character),
        }
    }
    built
}

/// `body` as a listing that prints whole file names, one to a line: a
/// `grep -l`, `rg -l`, `git grep -l`, `find`, `git ls-files` or `ls`,
/// optionally cut down by filters that keep or drop whole lines.
pub(super) fn listing(body: &str) -> Option<Listing> {
    // A quote inside a word, an escape or an expansion is not read here.
    if body.contains(['$', '\\', '~', '\n']) {
        return None;
    }
    let chars: Vec<char> = body.chars().collect();
    let mut items = lex::items(&lex::tokenize(&chars)?)?;
    let (stages, separator) = items.pop()?;
    if !items.is_empty() || separator != Token::Sequence || body.trim_end().ends_with(';') {
        return None;
    }
    let mut stages = stages.iter().map(|stage| {
        stage
            .iter()
            .map(|&(from, to)| chars[from..to].iter().collect::<String>())
            .filter(|word| word != "2>/dev/null")
            .collect::<Vec<_>>()
    });
    let producer = stages.next()?;
    if producer.iter().any(|word| redirects(word)) {
        return None;
    }
    let filters: Vec<Vec<String>> = stages.collect();
    if !filters.iter().all(|stage| keeps_lines(stage))
        || filters.iter().any(|stage| {
            stage[0] == "grep"
                && stage
                    .last()
                    .is_some_and(|word| picks_credentials(&unquoted(word)))
        })
    {
        return None;
    }
    let (program, raw) = producer.split_first()?;
    let arguments: Vec<String> = raw.iter().map(|word| unquoted(word)).collect();
    // An option is read by its spelling, so it has to be written without a
    // quote in front.
    if raw
        .iter()
        .zip(&arguments)
        .any(|(raw, word)| word.starts_with('-') != raw.starts_with('-'))
    {
        return None;
    }
    if name_patterns(program, &arguments).any(picks_credentials) {
        return None;
    }
    match program.as_str() {
        "grep" | "rg" => search(program, raw, &arguments),
        "find" => find(&arguments),
        "git" => git(&arguments),
        "ls" => entries(raw, &arguments),
        _ => None,
    }
    .filter(|listing| !listing.null_separated || filters.is_empty())
}

/// The words that choose files by name. A listing only prints the names, so
/// its own check sets these aside, but a reader opens what they pick.
fn name_patterns<'a>(
    program: &'a str,
    arguments: &'a [String],
) -> impl Iterator<Item = &'a str> + 'a {
    let mut before = "";
    arguments.iter().filter_map(move |word| {
        let option = std::mem::replace(&mut before, word);
        match program {
            "grep" | "rg" => {
                let names = |text: &str| {
                    listed("--include --glob --iglob -g", text)
                        || (text.starts_with('-')
                            && !text.starts_with("--")
                            && text.ends_with('g')
                            && program == "rg")
                };
                let joined = ["--include=", "--glob=", "--iglob=", "-g"]
                    .iter()
                    .find_map(|name| word.strip_prefix(name));
                joined.or(names(option).then_some(word))
            }
            "find" => option.starts_with('-').then_some(word),
            // A literal folder is judged by the content search, a pattern by
            // its text.
            "ls" => word.rsplit('/').next(),
            _ => None,
        }
    })
}

/// Whether a name pattern spells a credential, with or without its wildcards.
fn picks_credentials(pattern: &str) -> bool {
    let literal = pattern.replace(['*', '?', '[', ']', '^', '$'], "");
    let spells = |text: &str| {
        crate::pretool::sensitive_command(text)
            || guard_secure_fs::credential_named_path(std::path::Path::new(text))
    };
    spells(pattern) || spells(&literal)
}

/// `head`, `tail`, `sort`, `uniq` and `grep`, with nothing that cuts,
/// joins or numbers a line.
fn keeps_lines(stage: &[String]) -> bool {
    let Some((program, rest)) = stage.split_first() else {
        return false;
    };
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    match (program.as_str(), rest) {
        ("head" | "tail", []) => true,
        ("head" | "tail", [count]) => {
            digits(count.trim_start_matches("-n").trim_start_matches('-')) && count.starts_with('-')
        }
        ("head" | "tail", [option, count]) => option == "-n" && digits(count),
        ("sort", options) => options.iter().all(|word| listed("-u -r -V -f", word)),
        ("uniq", []) => true,
        ("grep", [options @ .., pattern]) => {
            !pattern.starts_with('-')
                && !redirects(pattern)
                && options
                    .iter()
                    .all(|word| listed("-v -i -E -F -w -vE -Ev -vi -iv -vF -iE -Ei", word))
        }
        _ => false,
    }
}

/// `word` without the flag that prints names: nothing when it was only that
/// flag. `None` for an option whose name holds a quote or an escape, since
/// `-l'l'` is the flag `-ll` under another spelling. A value after `=` is kept
/// as written.
fn without_listing_flag(word: &str) -> Option<Option<String>> {
    let Some(option) = word.strip_prefix('-').filter(|name| !name.is_empty()) else {
        return Some(Some(word.to_owned()));
    };
    let (name, value) = option
        .split_once('=')
        .map_or((option, false), |(name, _)| (name, true));
    if !name
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '-')
    {
        return None;
    }
    if value || name.starts_with('-') {
        return Some((name != "-files-with-matches").then(|| word.to_owned()));
    }
    let flags = name.replace('l', "");
    Some((!flags.is_empty()).then(|| format!("-{flags}")))
}

/// The same search printing the matching lines instead of the names.
fn search(program: &str, raw: &[String], arguments: &[String]) -> Option<Listing> {
    let shape = fanout::listing::shape(program, arguments).filter(|shape| !shape.null_separated)?;
    // In `--exclude -l` the second word is a file name, not the flag to drop.
    if arguments
        .windows(2)
        .any(|pair| pair[1].starts_with('-') && fanout::listing::takes_value(program, &pair[0]))
    {
        return None;
    }
    // Forced colour puts escape codes around each name.
    if arguments.iter().enumerate().any(|(at, word)| {
        let when = match word.split_once('=') {
            Some(("--color" | "--colour", when)) => Some(when),
            _ if listed("--color --colour", word) => arguments.get(at + 1).map(String::as_str),
            _ => return false,
        };
        !when.is_some_and(|when| listed("never auto", when))
    }) {
        return None;
    }
    let content = raw
        .iter()
        .map(|word| without_listing_flag(word))
        .collect::<Option<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect::<Vec<String>>();
    Some(Listing {
        roots: shape.roots.iter().map(|root| (*root).to_owned()).collect(),
        content: format!("{program} {}", content.join(" ")),
        links: false,
        patterns: true,
        flat: false,
        on_disk: true,
        null_separated: false,
        escaped: false,
    })
}

fn find(arguments: &[String]) -> Option<Listing> {
    let shape = fanout::find_shape(arguments).filter(|shape| !shape.print0)?;
    // Without `-type f` the name can be a folder, and a search handed a folder
    // reads everything below it, so only then is the whole root searched.
    // Without an action of its own, `-name a -prune -o REST` prints what the
    // pruned branch matched as well, whatever that is.
    let prints_pruned = arguments.iter().any(|word| word == "-prune") && !shape.print;
    let regular_files_only = shape.regular_files_only && !prints_pruned;
    let bounded = regular_files_only && !arguments.iter().any(|word| word == "-iname");
    let include = shape
        .patterns
        .first()
        .filter(|pattern| bounded && !pattern.contains('\''))
        .map_or(String::new(), |pattern| format!("--include='{pattern}' "));
    recursive(shape.roots.to_vec(), &include, !regular_files_only, true)
}

fn git(arguments: &[String]) -> Option<Listing> {
    match arguments.split_first()? {
        (verb, rest) if verb == "ls-files" => {
            let named = |word: &&String| {
                !listed(
                    "-- -z -c -m -o -co --cached --modified --others --exclude-standard",
                    word,
                )
            };
            let mut roots: Vec<String> = rest.iter().filter(named).cloned().collect();
            if roots.is_empty() {
                roots.push(".".to_owned());
            }
            let null_separated = rest.iter().any(|word| word == "-z");
            recursive(roots, "", true, false).map(|listing| Listing {
                null_separated,
                escaped: !null_separated,
                ..listing
            })
        }
        (verb, rest) if verb == "grep" => {
            let at = rest.iter().position(|word| word == "--")?;
            let (pattern, options) = rest[..at].split_last()?;
            let names = |word: &String| listed("-l -il -li -nl -ln -El -lE -Fl -lF -wl -lw", word);
            (!pattern.starts_with('-')
                && options.iter().any(names)
                && options
                    .iter()
                    .all(|word| names(word) || listed("-i -n -E -F -w", word)))
            // A file left out of a sparse checkout is searched in the index.
            .then(|| recursive(rest[at + 1..].to_vec(), "", true, false))
            .flatten()
            .map(|listing| Listing {
                escaped: true,
                ..listing
            })
        }
        _ => None,
    }
}

/// A listing whose names all lie below `roots`, each a literal path.
fn recursive(roots: Vec<String>, include: &str, links: bool, on_disk: bool) -> Option<Listing> {
    if roots.is_empty()
        || roots
            .iter()
            .any(|root| root.starts_with(['-', ':']) || root.contains('\'') || patterned(root))
    {
        return None;
    }
    let operands: Vec<String> = roots.iter().map(|root| format!("'{root}'")).collect();
    Some(Listing {
        content: format!("grep -rn {include}{EVERY_LINE} {}", operands.join(" ")),
        roots,
        links,
        patterns: false,
        flat: false,
        on_disk,
        null_separated: false,
        escaped: false,
    })
}

/// `ls -t docs/*.md`. An operand has to be a pattern: `ls docs` prints names
/// without the folder, which is another file where the reader runs.
fn entries(raw: &[String], arguments: &[String]) -> Option<Listing> {
    let (options, roots): (Vec<&String>, Vec<&String>) =
        arguments.iter().partition(|word| word.starts_with('-'));
    let plain = options.iter().all(|word| {
        word.len() > 1
            && word[1..]
                .chars()
                .all(|c| matches!(c, '1' | 't' | 'r' | 'S'))
    });
    // A folder a pattern matches is listed by its bare names too, so the
    // pattern has to end in an extension, which no folder beside the files
    // may have (`Names::plain`).
    let files = roots.iter().all(|root| {
        root.rsplit_once('/')
            .is_some_and(|(parent, last)| !patterned(parent) && last.starts_with("*."))
    });
    if !plain || roots.is_empty() || !files {
        return None;
    }
    let operands: Vec<&str> = raw
        .iter()
        .filter(|word| !word.starts_with('-'))
        .map(String::as_str)
        .collect();
    Some(Listing {
        roots: roots.into_iter().cloned().collect(),
        content: format!("grep -n {EVERY_LINE} {}", operands.join(" ")),
        links: true,
        patterns: true,
        flat: true,
        on_disk: true,
        null_separated: false,
        escaped: false,
    })
}
