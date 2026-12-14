//! `rg` for the workspace reader: its walk, ignore files and globs.
use super::*;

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

/// A folder's ignore rules, kept while the walk is below it, one set per
/// ignore file kind from the highest precedence down: `.rgignore`, `.ignore`,
/// `.gitignore`.
struct Level {
    dir: PathBuf,
    rules: [Vec<Rule>; 3],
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
        // Highest precedence first, as ripgrep reads them.
        let names = [".rgignore", ".ignore", ".gitignore"];
        let mut sets: [Vec<Rule>; 3] = Default::default();
        for (set, name) in sets.iter_mut().zip(names) {
            if name == ".gitignore" && !self.git {
                continue;
            }
            if let Ok(bytes) = self.ctx.fs.read(&dir.join(name)) {
                *set = rules(&String::from_utf8_lossy(&bytes));
            }
        }
        self.levels.push(Level {
            dir: dir.to_path_buf(),
            rules: sets,
        });
    }

    /// Load the ignore files of the folders above `dir`, from the root down,
    /// as ripgrep does when it searches a subfolder: a rule in a parent's
    /// `.gitignore` still applies below it.
    fn load_parents(&mut self, dir: &Path) {
        let root = self.ctx.fs.root.clone();
        let mut parents: Vec<PathBuf> = dir
            .ancestors()
            .skip(1)
            .take_while(|folder| folder.starts_with(&root))
            .map(Path::to_path_buf)
            .collect();
        parents.reverse();
        for folder in parents {
            self.load(&folder);
        }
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
        // A kind of ignore file outranks every lower kind at any depth; within
        // one kind the closest folder decides.
        for kind_rules in 0..3 {
            for level in self.levels.iter().rev() {
                let Ok(inner) = path.strip_prefix(&level.dir) else {
                    continue;
                };
                let inner = inner
                    .components()
                    .map(|part| part.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                if let Some(keep) = judge(&level.rules[kind_rules], &inner, kind) {
                    return keep;
                }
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
pub(crate) fn rg(words: &[String], _stdin: &[u8], ctx: &Ctx<'_>) -> Output {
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
                walker.load_parents(&path);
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
            let count = print.search(&matcher, Some(shown.as_str()), named, &bytes, &mut part);
            if count > 0 {
                matched = true;
                output.overflow |= part.overflow;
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
