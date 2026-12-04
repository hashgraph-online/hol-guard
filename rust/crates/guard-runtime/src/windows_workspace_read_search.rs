//! `grep`, `rg` and `find` for the workspace reader, with only the options
//! the reader grammar admits. Walks go through [`super::Fs`], so they never
//! leave the root, follow a link or see a withheld file.
use super::{lines, tool, Ctx, Kind, Output};
use regex::bytes::{Regex as Bytes, RegexBuilder};
use regex::Regex;
use std::path::{Path, PathBuf};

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

fn word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// The pattern a search runs, with `-w` and `-x` checked by hand so a match
/// that starts or ends in punctuation behaves as GNU grep and ripgrep do.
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
        } else {
            joined
        };
        let regex = RegexBuilder::new(&source)
            .case_insensitive(nocase)
            .unicode(false)
            .build()
            .ok()?;
        Some(Self { regex, word })
    }

    /// The matches in `line`, in order.
    fn matches(&self, line: &[u8]) -> Vec<(usize, usize)> {
        self.regex
            .find_iter(line)
            .map(|found| (found.start(), found.end()))
            .filter(|(start, end)| {
                !self.word
                    || (*start == 0 || !word_byte(line[start - 1]))
                        && (*end == line.len() || !word_byte(line[*end]))
                        && start != end
            })
            .collect()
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

/// Visit every entry below `dir` in pre-order; `visit` says whether to
/// descend into a folder.
fn walk(
    ctx: &Ctx<'_>,
    display: &str,
    dir: &Path,
    depth: usize,
    visit: &mut dyn FnMut(&str, &Path, Kind, usize) -> Result<bool, String>,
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
    /// selected lines.
    fn search(
        &self,
        matcher: &Matcher,
        name: Option<&str>,
        bytes: &[u8],
        output: &mut Output,
    ) -> usize {
        let prefix = name.map(|name| format!("{name}:")).unwrap_or_default();
        let mut selected = 0;
        for (index, line) in lines(bytes).into_iter().enumerate() {
            if self.max.is_some_and(|max| selected >= max) {
                break;
            }
            let found = matcher.matches(line);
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
    let mut search = |name: Option<&str>, bytes: &[u8], output: &mut Output| {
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
            .search(&matcher, name, bytes, &mut hidden);
            if found > 0 && !print.quiet {
                output.error(&format!(
                    "grep: {}: binary file matches",
                    name.unwrap_or("(standard input)")
                ));
            }
            found
        } else {
            print.search(&matcher, name, bytes, output)
        };
        selected |= count > 0;
        listed |= print.without && count == 0;
    };
    if operands.is_empty() && !recursive {
        search(None, stdin, &mut output);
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
                    Ok(bytes) => search(named.then_some(operand.as_str()), &bytes, &mut output),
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
                            Ok(bytes) => {
                                search(named.then_some(shown.as_str()), &bytes, &mut output)
                            }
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

/// One rule of a `.gitignore`, `.ignore` or `.rgignore` file.
struct Rule {
    regex: Regex,
    negate: bool,
    dir_only: bool,
    anchored: bool,
}

fn rules(text: &str) -> Vec<Rule> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim_end();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let (negate, line) = match line.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, line.strip_prefix('\\').unwrap_or(line)),
            };
            let (dir_only, line) = match line.strip_suffix('/') {
                Some(rest) => (true, rest),
                None => (false, line),
            };
            let anchored = line.contains('/');
            let line = line.strip_prefix('/').unwrap_or(line);
            Some(Rule {
                regex: glob(line, true, false)?,
                negate,
                dir_only,
                anchored,
            })
        })
        .collect()
}

/// `Some(true)` to keep, `Some(false)` to skip, `None` when no rule names
/// the entry; the last matching rule wins.
fn judge(rules: &[Rule], relative: &str, kind: Kind) -> Option<bool> {
    let name = base(relative);
    let mut verdict = None;
    for rule in rules {
        if rule.dir_only && kind != Kind::Dir {
            continue;
        }
        let subject = if rule.anchored { relative } else { name };
        if rule.regex.is_match(subject) {
            verdict = Some(rule.negate);
        }
    }
    verdict
}

/// A folder's ignore rules, kept while the walk is below it.
struct Level {
    dir: PathBuf,
    rules: Vec<Rule>,
}

struct Walker<'a> {
    ctx: &'a Ctx<'a>,
    hidden: bool,
    ignore: bool,
    git: bool,
    overrides: Vec<(Regex, bool, bool)>,
    whitelists: bool,
    levels: Vec<Level>,
}

impl Walker<'_> {
    fn load(&mut self, dir: &Path) {
        if !self.ignore {
            return;
        }
        let mut text = String::new();
        let names: &[&str] = if self.git {
            &[".gitignore", ".ignore", ".rgignore"]
        } else {
            &[".ignore", ".rgignore"]
        };
        for name in names {
            if let Ok(bytes) = self.ctx.fs.read(&dir.join(name)) {
                text.push_str(&String::from_utf8_lossy(&bytes));
                text.push('\n');
            }
        }
        self.levels.push(Level {
            dir: dir.to_path_buf(),
            rules: rules(&text),
        });
    }

    /// Whether the walk keeps `shown` (its path from where rg runs).
    fn keep(&self, shown: &str, path: &Path, kind: Kind) -> bool {
        let relative = shown.trim_start_matches("./");
        let mut verdict = None;
        for (regex, keep, anchored) in &self.overrides {
            let subject = if *anchored { relative } else { base(relative) };
            if regex.is_match(subject) {
                verdict = Some(*keep);
            }
        }
        if let Some(keep) = verdict {
            return keep;
        }
        if self.whitelists && kind == Kind::File {
            return false;
        }
        for level in self.levels.iter().rev() {
            let Ok(inner) = path.strip_prefix(&level.dir) else {
                continue;
            };
            let inner = inner
                .components()
                .map(|part| part.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            if let Some(keep) = judge(&level.rules, &inner, kind) {
                return keep;
            }
        }
        self.hidden || !base(relative).starts_with('.')
    }

    fn files(
        &mut self,
        display: &str,
        dir: &Path,
        found: &mut Vec<(String, PathBuf)>,
    ) -> Result<(), String> {
        self.load(dir);
        for (name, kind) in self.ctx.fs.list(dir)? {
            let shown = join(display, &name);
            let path = dir.join(&name);
            if !self.keep(&shown, &path, kind) {
                continue;
            }
            match kind {
                Kind::File => found.push((shown, path)),
                Kind::Dir => self.files(&shown, &path, found)?,
            }
        }
        self.levels.pop();
        Ok(())
    }
}

/// Whether `dir` or a folder above it inside the root holds `.git`.
fn in_repository(ctx: &Ctx<'_>, dir: &Path) -> bool {
    let mut current = Some(dir);
    while let Some(folder) = current {
        if !folder.starts_with(&ctx.fs.root) {
            break;
        }
        if std::fs::symlink_metadata(folder.join(".git")).is_ok() {
            return true;
        }
        current = folder.parent();
    }
    false
}

/// ripgrep with the flags the reader grammar admits, as it prints to a pipe:
/// no heading, and line numbers only with `-n`.
pub(super) fn rg(words: &[String], _stdin: &[u8], ctx: &Ctx<'_>) -> Output {
    let mut output = Output::default();
    let mut flags = String::new();
    let mut patterns = Vec::new();
    let mut operands = Vec::new();
    let mut globs = Vec::new();
    let mut max = None;
    let mut list_files = false;
    let mut iter = words.iter();
    while let Some(word) = iter.next() {
        if let Some(value) = word.strip_prefix("--glob=") {
            globs.push(value.to_owned());
            continue;
        }
        match word.as_str() {
            "--files" => list_files = true,
            "--hidden" => flags.push('.'),
            "--no-ignore" => flags.push('u'),
            "--no-heading" => {}
            "--with-filename" => flags.push('H'),
            "--line-number" => flags.push('n'),
            "--ignore-case" => flags.push('i'),
            "--smart-case" => flags.push('S'),
            "--fixed-strings" => flags.push('F'),
            "--files-with-matches" => flags.push('l'),
            "--count" => flags.push('c'),
            "--word-regexp" => flags.push('w'),
            "-g" | "--glob" => globs.extend(iter.next().cloned()),
            "-e" | "--regexp" => patterns.extend(iter.next().cloned()),
            "-m" | "--max-count" => max = iter.next().and_then(|count| count.parse().ok()),
            flag if flag.starts_with('-') && flag.len() > 1 && !flag.starts_with("--") => {
                flags.push_str(&flag[1..])
            }
            _ if patterns.is_empty() && !list_files && !flags.contains('e') => {
                patterns.push(word.clone());
                flags.push('e');
            }
            _ => operands.push(word.clone()),
        }
    }
    let has = |flag: char| flags.contains(flag);
    let unrestricted = flags.matches('u').count();
    let nocase = has('i')
        || (has('S')
            && !patterns
                .iter()
                .any(|pattern| pattern.chars().any(char::is_uppercase)));
    let converted: Vec<String> = patterns
        .iter()
        .map(|pattern| {
            if has('F') {
                regex::escape(pattern)
            } else {
                pattern.clone()
            }
        })
        .collect();
    let matcher = if list_files {
        None
    } else {
        match Matcher::new(&converted, false, has('w'), nocase) {
            Some(matcher) => Some(matcher),
            None => {
                output.error("rg: the pattern is not one Guard's reader can run");
                output.status = 2;
                return output;
            }
        }
    };
    let overrides: Vec<(Regex, bool, bool)> = globs
        .iter()
        .filter_map(|text| {
            let (keep, text) = match text.strip_prefix('!') {
                Some(rest) => (false, rest),
                None => (true, text.as_str()),
            };
            let text = text.trim_end_matches('/');
            let anchored = text.contains('/');
            let text = text.strip_prefix('/').unwrap_or(text);
            Some((glob(text, true, false)?, keep, anchored))
        })
        .collect();
    let whitelists = overrides.iter().any(|(_, keep, _)| *keep);
    let implicit = operands.is_empty();
    if implicit {
        operands.push(".".to_owned());
    }
    let mut failed = false;
    let mut found = Vec::new();
    let mut single_file = operands.len() == 1;
    for operand in &operands {
        let path = ctx.fs.resolve(ctx.cwd, operand);
        let kind = path.as_deref().and_then(|path| ctx.fs.kind(path));
        let (Some(path), Some(kind)) = (path, kind) else {
            output.error(&format!(
                "rg: {operand}: No such file or directory (os error 2)"
            ));
            failed = true;
            continue;
        };
        match kind {
            Kind::File => found.push((operand.clone(), path)),
            Kind::Dir => {
                single_file = false;
                let mut walker = Walker {
                    ctx,
                    hidden: has('.') || unrestricted >= 2,
                    ignore: unrestricted == 0,
                    git: in_repository(ctx, &path),
                    overrides: overrides.clone(),
                    whitelists,
                    levels: Vec::new(),
                };
                let display = if implicit { "" } else { operand.as_str() };
                if let Err(reason) = walker.files(display, &path, &mut found) {
                    output.error(&format!("rg: {operand}: {reason}"));
                    failed = true;
                }
            }
        }
    }
    let mut matched = false;
    if let Some(matcher) = matcher {
        let print = Print {
            number: has('n') && !has('N'),
            only: false,
            invert: false,
            count: has('c'),
            files: has('l'),
            without: false,
            quiet: false,
            max,
        };
        let named = has('H') || !single_file;
        for (shown, path) in found {
            let Ok(bytes) = ctx.fs.read(&path) else {
                output.error(&format!("rg: {shown}: Permission denied (os error 5)"));
                failed = true;
                continue;
            };
            if binary(&bytes) && !has('a') && unrestricted < 3 {
                continue;
            }
            let mut part = Output::default();
            let count = print.search(&matcher, named.then_some(shown.as_str()), &bytes, &mut part);
            if count > 0 {
                matched = true;
                output.out(&part.stdout);
            }
        }
    } else {
        for (shown, _) in &found {
            output.line(shown);
        }
        matched = !found.is_empty();
    }
    output.status = if failed {
        2
    } else if matched {
        0
    } else {
        1
    };
    output
}

/// A `find` expression.
enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Name(Regex),
    Path(Regex),
    Type(Kind),
    Empty,
    Print,
    True,
    Exec(Vec<String>, bool),
}

struct Parser<'a> {
    words: &'a [String],
    at: usize,
    max: Option<usize>,
    min: usize,
    acts: bool,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&str> {
        self.words.get(self.at).map(String::as_str)
    }

    fn take(&mut self) -> Option<String> {
        let word = self.words.get(self.at).cloned();
        self.at += 1;
        word
    }

    fn or(&mut self) -> Result<Expr, String> {
        let mut left = self.and()?;
        while matches!(self.peek(), Some("-o") | Some("-or")) {
            self.at += 1;
            left = Expr::Or(Box::new(left), Box::new(self.and()?));
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Expr, String> {
        let mut left = self.not()?;
        loop {
            match self.peek() {
                None | Some("-o") | Some("-or") | Some(")") => return Ok(left),
                Some("-a") | Some("-and") => self.at += 1,
                _ => {}
            }
            left = Expr::And(Box::new(left), Box::new(self.not()?));
        }
    }

    fn not(&mut self) -> Result<Expr, String> {
        if matches!(self.peek(), Some("!") | Some("-not")) {
            self.at += 1;
            return Ok(Expr::Not(Box::new(self.not()?)));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Expr, String> {
        let word = self.take().ok_or("find: expected an expression")?;
        let mut argument = || {
            self.take()
                .ok_or(format!("find: missing argument to `{word}'"))
        };
        Ok(match word.as_str() {
            "(" => {
                let inner = self.or()?;
                if self.take().as_deref() != Some(")") {
                    return Err("find: invalid expression; expected `)'".to_owned());
                }
                inner
            }
            "-maxdepth" => {
                self.max = argument()?.parse().ok();
                Expr::True
            }
            "-mindepth" => {
                self.min = argument()?.parse().unwrap_or(0);
                Expr::True
            }
            "-name" | "-iname" => {
                let nocase = word == "-iname";
                Expr::Name(glob(&argument()?, false, nocase).ok_or("find: invalid pattern")?)
            }
            "-path" | "-ipath" => {
                let nocase = word == "-ipath";
                Expr::Path(glob(&argument()?, false, nocase).ok_or("find: invalid pattern")?)
            }
            "-type" => match argument()?.as_str() {
                "f" => Expr::Type(Kind::File),
                "d" => Expr::Type(Kind::Dir),
                other => return Err(format!("find: Unknown argument to -type: {other}")),
            },
            "-empty" => Expr::Empty,
            "-print" => {
                self.acts = true;
                Expr::Print
            }
            "-exec" => {
                self.acts = true;
                let mut command = Vec::new();
                loop {
                    let part = self.take().ok_or("find: missing argument to `-exec'")?;
                    if part == ";" {
                        break Expr::Exec(command, false);
                    }
                    if part == "+" && command.last().is_some_and(|last| last == "{}") {
                        command.pop();
                        break Expr::Exec(command, true);
                    }
                    command.push(part);
                }
            }
            other => return Err(format!("find: unknown predicate `{other}'")),
        })
    }
}

struct Finder<'a> {
    ctx: &'a Ctx<'a>,
    output: Output,
    batches: Vec<(Vec<String>, Vec<String>)>,
}

impl Finder<'_> {
    fn eval(&mut self, expr: &Expr, shown: &str, path: &Path, kind: Kind) -> bool {
        match expr {
            Expr::And(left, right) => {
                self.eval(left, shown, path, kind) && self.eval(right, shown, path, kind)
            }
            Expr::Or(left, right) => {
                self.eval(left, shown, path, kind) || self.eval(right, shown, path, kind)
            }
            Expr::Not(inner) => !self.eval(inner, shown, path, kind),
            Expr::Name(regex) => regex.is_match(base(shown)),
            Expr::Path(regex) => regex.is_match(shown),
            Expr::Type(want) => *want == kind,
            Expr::Empty => match kind {
                Kind::File => std::fs::symlink_metadata(path).is_ok_and(|meta| meta.len() == 0),
                Kind::Dir => self
                    .ctx
                    .fs
                    .list(path)
                    .is_ok_and(|entries| entries.is_empty()),
            },
            Expr::Print => {
                self.output.line(shown);
                true
            }
            Expr::True => true,
            Expr::Exec(command, false) => {
                let argv: Vec<String> = command
                    .iter()
                    .map(|word| word.replace("{}", shown))
                    .collect();
                let run = tool(&argv, b"", self.ctx);
                self.output.out(&run.stdout);
                self.output.stderr.extend_from_slice(&run.stderr);
                run.status == 0
            }
            Expr::Exec(command, true) => {
                match self.batches.iter_mut().find(|(argv, _)| argv == command) {
                    Some((_, names)) => names.push(shown.to_owned()),
                    None => self.batches.push((command.clone(), vec![shown.to_owned()])),
                }
                true
            }
        }
    }
}

/// GNU `find` with the tests and actions the reader grammar admits.
pub(super) fn find(words: &[String], ctx: &Ctx<'_>) -> Output {
    let start = words
        .iter()
        .position(|word| word.starts_with('-') || word == "(" || word == "!")
        .unwrap_or(words.len());
    let mut starts: Vec<String> = words[..start].to_vec();
    if starts.is_empty() {
        starts.push(".".to_owned());
    }
    let mut parser = Parser {
        words: &words[start..],
        at: 0,
        max: None,
        min: 0,
        acts: false,
    };
    let parsed = if words.len() == start {
        Ok(Expr::True)
    } else {
        parser.or().and_then(|expr| {
            if parser.at < parser.words.len() {
                Err(format!(
                    "find: paths must precede expression: `{}'",
                    parser.words[parser.at]
                ))
            } else {
                Ok(expr)
            }
        })
    };
    let expr = match parsed {
        Ok(expr) if parser.acts => expr,
        Ok(expr) => Expr::And(Box::new(expr), Box::new(Expr::Print)),
        Err(message) => {
            let mut output = Output::default();
            output.error(&message);
            output.status = 1;
            return output;
        }
    };
    let (max, min) = (parser.max, parser.min);
    let mut finder = Finder {
        ctx,
        output: Output::default(),
        batches: Vec::new(),
    };
    let mut failed = false;
    for start in &starts {
        let path = ctx.fs.resolve(ctx.cwd, start);
        let kind = path.as_deref().and_then(|path| ctx.fs.kind(path));
        let (Some(path), Some(kind)) = (path, kind) else {
            finder
                .output
                .error(&format!("find: '{start}': No such file or directory"));
            failed = true;
            continue;
        };
        let shown = if start.len() > 1 {
            start.trim_end_matches('/').to_owned()
        } else {
            start.clone()
        };
        if min == 0 {
            finder.eval(&expr, &shown, &path, kind);
        }
        if kind == Kind::Dir && max != Some(0) {
            let walked = walk(ctx, &shown, &path, 0, &mut |shown, path, kind, depth| {
                if depth >= min {
                    finder.eval(&expr, shown, path, kind);
                }
                Ok(max.is_none_or(|max| depth < max))
            });
            if let Err(reason) = walked {
                finder.output.error(&format!("find: '{shown}': {reason}"));
                failed = true;
            }
        }
    }
    for (command, names) in std::mem::take(&mut finder.batches) {
        let mut argv = command.clone();
        argv.extend(names);
        let run = tool(&argv, b"", ctx);
        finder.output.out(&run.stdout);
        finder.output.stderr.extend_from_slice(&run.stderr);
        failed |= run.status != 0;
    }
    let mut output = finder.output;
    output.status = i32::from(failed);
    output
}
