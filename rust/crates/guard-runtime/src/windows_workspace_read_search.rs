//! `grep`, `rg` and `find` for the workspace reader, with only the options
//! the reader grammar admits. Walks go through [`super::Fs`], so they never
//! leave the root, follow a link or see a withheld file.
use super::{lines, tool, Ctx, Kind, Output};
use regex::bytes::{Regex as Bytes, RegexBuilder};
use regex::Regex;
use std::path::{Path, PathBuf};

#[path = "windows_workspace_read_find.rs"]
mod find;
#[path = "windows_workspace_read_rg.rs"]
mod rg;
pub(super) use find::find;
pub(super) use rg::rg;

/// A shell or gitignore glob as an anchored regex. In gitignore mode `*`
/// and `?` stop at `/`, `**` crosses folders and `{a,b}` picks one of its
/// parts; otherwise `*` matches any text, as `fnmatch` does without
/// `FNM_PATHNAME`.
pub(super) fn glob(pattern: &str, git: bool, nocase: bool) -> Option<Regex> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::from(if nocase { "(?i)^" } else { "^" });
    let mut braces = 0usize;
    let mut index = 0;
    while index < chars.len() {
        let c = chars[index];
        match c {
            '*' if git && chars.get(index + 1) == Some(&'*') => {
                while chars.get(index + 1) == Some(&'*') {
                    index += 1;
                }
                if chars.get(index + 1) == Some(&'/') {
                    index += 1;
                    out.push_str("(?:.*/)?");
                } else {
                    out.push_str(".*");
                }
            }
            '*' => out.push_str(if git { "[^/]*" } else { ".*" }),
            '?' => out.push_str(if git { "[^/]" } else { "." }),
            '[' => match class(&chars[index..]) {
                Some((text, used)) => {
                    out.push_str(&text);
                    index += used - 1;
                }
                None => out.push_str(r"\["),
            },
            '{' if git => {
                braces += 1;
                out.push_str("(?:");
            }
            ',' if git && braces > 0 => out.push('|'),
            '}' if git && braces > 0 => {
                braces -= 1;
                out.push(')');
            }
            '\\' => {
                index += 1;
                if let Some(next) = chars.get(index) {
                    out.push_str(&regex::escape(&next.to_string()));
                }
            }
            _ => out.push_str(&regex::escape(&c.to_string())),
        }
        index += 1;
    }
    if braces > 0 {
        return None;
    }
    out.push('$');
    Regex::new(&out).ok()
}

/// A `[...]` bracket at the start of `chars` as a regex class and the
/// characters it used, or `None` when it never closes.
fn class(chars: &[char]) -> Option<(String, usize)> {
    let mut out = String::from("[");
    let mut index = 1;
    if matches!(chars.get(index), Some('!') | Some('^')) {
        out.push('^');
        index += 1;
    }
    let first = index;
    while let Some(&c) = chars.get(index) {
        if c == ']' && index > first {
            out.push(']');
            return Some((out, index + 1));
        }
        if c == '[' && chars.get(index + 1) == Some(&':') {
            let rest: String = chars[index..].iter().collect();
            if let Some(end) = rest.find(":]") {
                out.push_str(&rest[..end + 2]);
                index += rest[..end + 2].chars().count();
                continue;
            }
        }
        match c {
            '\\' | '[' | ']' | '&' | '~' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
        index += 1;
    }
    None
}

/// A POSIX basic or extended regular expression in the regex crate's
/// syntax, or `None` for one it cannot express (a back-reference).
fn posix(pattern: &str, extended: bool) -> Option<String> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < chars.len() {
        let c = chars[index];
        let start = index == 0 || (!extended && out.ends_with("(?:"));
        match c {
            '\\' => {
                index += 1;
                let next = *chars.get(index)?;
                match next {
                    '1'..='9' => return None,
                    '(' | ')' | '{' | '}' | '|' | '+' | '?' if !extended => {
                        out.push_str(match next {
                            '(' => "(?:",
                            _ => "",
                        })
                    }
                    '<' | '>' | 'b' | 'B' | 'w' | 'W' | 's' | 'S' => {
                        out.push('\\');
                        out.push(next);
                    }
                    _ => out.push_str(&regex::escape(&next.to_string())),
                }
                if !extended && matches!(next, ')' | '{' | '}' | '|' | '+' | '?') {
                    out.push(next);
                }
            }
            '[' => {
                let (text, used) = class(&chars[index..])?;
                out.push_str(&text);
                index += used - 1;
            }
            '(' if extended => out.push_str("(?:"),
            '(' | ')' | '{' | '}' | '|' | '+' | '?' if !extended => {
                out.push('\\');
                out.push(c);
            }
            '*' if start => out.push_str(r"\*"),
            '^' if !start && !extended => out.push_str(r"\^"),
            _ => out.push(c),
        }
        index += 1;
    }
    Some(out)
}

/// The pattern a search runs. With `-w` the word boundary is part of the
/// pattern, so every alternative is tried at each position, as GNU grep and
/// ripgrep do: `a|ab` still finds the word `ab`.
struct Matcher {
    regex: Bytes,
    word: bool,
}

impl Matcher {
    fn new(patterns: &[String], whole_line: bool, word: bool, nocase: bool) -> Option<Self> {
        let joined = patterns
            .iter()
            .map(|pattern| format!("(?:{pattern})"))
            .collect::<Vec<_>>()
            .join("|");
        let source = if whole_line {
            format!("^(?:{joined})$")
        } else if word {
            format!("(?:^|[^0-9A-Za-z_])((?:{joined}))(?:[^0-9A-Za-z_]|$)")
        } else {
            joined
        };
        let regex = RegexBuilder::new(&source)
            .case_insensitive(nocase)
            .unicode(false)
            .build()
            .ok()?;
        Some(Self {
            regex,
            word: word && !whole_line,
        })
    }

    /// The matches in `line`, in order; with `first`, at most the first one,
    /// for modes that only select lines. A zero-length whole-word match still
    /// selects its line (`grep -w '^$'` matches an empty line).
    fn matches(&self, line: &[u8], first: bool) -> Vec<(usize, usize)> {
        let limit = if first { 1 } else { usize::MAX };
        if !self.word {
            return self
                .regex
                .find_iter(line)
                .take(limit)
                .map(|found| (found.start(), found.end()))
                .collect();
        }
        // The boundary after a word may start the next one, so the search
        // resumes where the word itself ended.
        let mut found = Vec::new();
        let mut at = 0;
        while at <= line.len() && found.len() < limit {
            let Some(captures) = self.regex.captures_at(line, at) else {
                break;
            };
            let Some(word) = captures.get(1) else {
                break;
            };
            found.push((word.start(), word.end()));
            at = if word.start() < word.end() {
                word.end()
            } else {
                word.end() + 1
            };
        }
        found
    }
}

fn join(display: &str, name: &str) -> String {
    if display.is_empty() {
        name.to_owned()
    } else if display.ends_with('/') {
        format!("{display}{name}")
    } else {
        format!("{display}/{name}")
    }
}

fn base(display: &str) -> &str {
    let trimmed = display.trim_end_matches('/');
    trimmed.rsplit('/').next().unwrap_or(trimmed)
}

type VisitEntry<'a> = dyn FnMut(&str, &Path, Kind, usize) -> Result<bool, String> + 'a;

/// Visit every entry below `dir` in pre-order; `visit` says whether to
/// descend into a folder.
fn walk(
    ctx: &Ctx<'_>,
    display: &str,
    dir: &Path,
    depth: usize,
    visit: &mut VisitEntry<'_>,
) -> Result<(), String> {
    for (name, kind) in ctx.fs.list(dir)? {
        let shown = join(display, &name);
        let path = dir.join(&name);
        if visit(&shown, &path, kind, depth + 1)? && kind == Kind::Dir {
            walk(ctx, &shown, &path, depth + 1, visit)?;
        }
    }
    Ok(())
}

fn binary(bytes: &[u8]) -> bool {
    bytes.contains(&0)
}

/// How one search prints what it found in one input.
#[derive(Clone, Copy)]
struct Print {
    number: bool,
    only: bool,
    invert: bool,
    count: bool,
    files: bool,
    without: bool,
    quiet: bool,
    max: Option<usize>,
}

impl Print {
    /// Search `bytes` and print what the mode asks for; the number of
    /// selected lines. `name` is the input's name (`None` for standard
    /// input); `prefixed` says whether matching lines carry it. A listing
    /// (`-l`, `-L`) always prints the name, as the tools do for one file.
    fn search(
        &self,
        matcher: &Matcher,
        name: Option<&str>,
        prefixed: bool,
        bytes: &[u8],
        output: &mut Output,
    ) -> usize {
        let prefix = name
            .filter(|_| prefixed)
            .map(|name| format!("{name}:"))
            .unwrap_or_default();
        let mut selected = 0;
        for (index, line) in lines(bytes).into_iter().enumerate() {
            if self.max.is_some_and(|max| selected >= max) {
                break;
            }
            // Only `-o` prints each match; every other mode selects lines.
            let found = matcher.matches(line, !(self.only && !self.count));
            if found.is_empty() != self.invert {
                continue;
            }
            selected += 1;
            if self.quiet || self.files || self.without {
                if self.quiet || self.files {
                    break;
                }
                continue;
            }
            if self.count {
                continue;
            }
            let number = if self.number {
                format!("{}:", index + 1)
            } else {
                String::new()
            };
            if self.only {
                for (start, end) in found.iter().filter(|(start, end)| start != end) {
                    output.out(format!("{prefix}{number}").as_bytes());
                    output.out(&line[*start..*end]);
                    output.out(b"\n");
                }
            } else {
                output.out(format!("{prefix}{number}").as_bytes());
                output.out(line);
                output.out(b"\n");
            }
        }
        let shown = name.unwrap_or("(standard input)");
        if self.files && selected > 0 && !self.quiet {
            output.line(shown);
        }
        if self.without && selected == 0 && !self.quiet {
            output.line(shown);
        }
        if self.count && !self.quiet {
            output.line(&format!("{prefix}{selected}"));
        }
        selected
    }
}

/// GNU `grep` with the flags the reader grammar admits.
pub(super) fn grep(words: &[String], stdin: &[u8], ctx: &Ctx<'_>) -> Output {
    let mut output = Output::default();
    let mut flags = String::new();
    let mut patterns: Vec<String> = Vec::new();
    let mut operands: Vec<String> = Vec::new();
    let mut include = Vec::new();
    let mut exclude = Vec::new();
    let mut exclude_dir = Vec::new();
    let mut max = None;
    let mut iter = words.iter();
    let mut ended = false;
    while let Some(word) = iter.next() {
        if !ended {
            if let Some(value) = word.strip_prefix("--include=") {
                include.extend(glob(value, false, false));
                continue;
            }
            if let Some(value) = word.strip_prefix("--exclude=") {
                exclude.extend(glob(value, false, false));
                continue;
            }
            if let Some(value) = word.strip_prefix("--exclude-dir=") {
                exclude_dir.extend(glob(value, false, false));
                continue;
            }
            match word.as_str() {
                "--" => {
                    ended = true;
                    continue;
                }
                "-e" => {
                    patterns.extend(iter.next().cloned());
                    continue;
                }
                "-m" => {
                    max = iter.next().and_then(|count| count.parse().ok());
                    continue;
                }
                flag if flag.starts_with('-') && flag.len() > 1 => {
                    flags.push_str(&flag[1..]);
                    continue;
                }
                _ => {}
            }
        }
        if patterns.is_empty() && !flags.contains('e') {
            patterns.push(word.clone());
            flags.push('e');
        } else {
            operands.push(word.clone());
        }
    }
    let has = |flag: char| flags.contains(flag);
    let extended = has('E');
    let split: Vec<String> = patterns
        .iter()
        .flat_map(|pattern| pattern.split('\n').map(str::to_owned).collect::<Vec<_>>())
        .collect();
    let converted: Option<Vec<String>> = split
        .iter()
        .map(|pattern| {
            if has('F') {
                Some(regex::escape(pattern))
            } else {
                posix(pattern, extended)
            }
        })
        .collect();
    let Some(matcher) =
        converted.and_then(|patterns| Matcher::new(&patterns, has('x'), has('w'), has('i')))
    else {
        output.error("grep: the pattern is not one Guard's reader can run");
        output.status = 2;
        return output;
    };
    let print = Print {
        number: has('n'),
        only: has('o'),
        invert: has('v'),
        count: has('c'),
        files: has('l'),
        without: has('L'),
        quiet: has('q'),
        max,
    };
    let recursive = has('r');
    let mut selected = false;
    let mut listed = false;
    let mut failed = false;
    let mut search = |name: Option<&str>, prefixed: bool, bytes: &[u8], output: &mut Output| {
        if binary(bytes) && has('I') {
            return;
        }
        let quiet_binary = binary(bytes) && !print.count && !print.files && !print.without;
        let count = if quiet_binary {
            let mut hidden = Output::default();
            let found = Print {
                quiet: true,
                ..print
            }
            .search(&matcher, name, prefixed, bytes, &mut hidden);
            if found > 0 && !print.quiet {
                output.error(&format!(
                    "grep: {}: binary file matches",
                    name.unwrap_or("(standard input)")
                ));
            }
            found
        } else {
            print.search(&matcher, name, prefixed, bytes, output)
        };
        selected |= count > 0;
        listed |= print.without && count == 0;
    };
    if operands.is_empty() && !recursive {
        search(None, false, stdin, &mut output);
    } else {
        let implicit = operands.is_empty();
        if implicit {
            operands.push(".".to_owned());
        }
        let many = operands.len() > 1;
        for operand in &operands {
            let path = ctx.fs.resolve(ctx.cwd, operand);
            let kind = path.as_deref().and_then(|path| ctx.fs.kind(path));
            let (Some(path), Some(kind)) = (path, kind) else {
                if !has('s') {
                    output.error(&format!("grep: {operand}: No such file or directory"));
                }
                failed = true;
                continue;
            };
            let named = has('H') || (!has('h') && (many || (recursive && kind == Kind::Dir)));
            match kind {
                Kind::File => match ctx.fs.read(&path) {
                    Ok(bytes) => search(Some(operand.as_str()), named, &bytes, &mut output),
                    Err(reason) => {
                        if !has('s') {
                            output.error(&format!("grep: {operand}: {reason}"));
                        }
                        failed = true;
                    }
                },
                Kind::Dir if !recursive => {
                    if !has('s') {
                        output.error(&format!("grep: {operand}: Is a directory"));
                    }
                    failed = true;
                }
                Kind::Dir => {
                    let display = if implicit { "" } else { operand.as_str() };
                    let mut files = Vec::new();
                    let walked = walk(ctx, display, &path, 0, &mut |shown, path, kind, _| {
                        let name = base(shown);
                        if kind == Kind::Dir {
                            return Ok(!exclude_dir.iter().any(|glob| glob.is_match(name)));
                        }
                        let kept = (include.is_empty()
                            || include.iter().any(|glob| glob.is_match(name)))
                            && !exclude.iter().any(|glob| glob.is_match(name));
                        if kept {
                            files.push((shown.to_owned(), path.to_path_buf()));
                        }
                        Ok(false)
                    });
                    for (shown, path) in files {
                        match ctx.fs.read(&path) {
                            Ok(bytes) => search(Some(shown.as_str()), named, &bytes, &mut output),
                            Err(reason) => {
                                if !has('s') {
                                    output.error(&format!("grep: {shown}: {reason}"));
                                }
                                failed = true;
                            }
                        }
                    }
                    if let Err(reason) = walked {
                        output.error(&format!("grep: {operand}: {reason}"));
                        failed = true;
                    }
                }
            }
        }
    }
    let success = if print.without { listed } else { selected };
    output.status = if print.quiet && success {
        0
    } else if failed {
        2
    } else if success {
        0
    } else {
        1
    };
    output
}
