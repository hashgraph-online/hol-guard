//! `find` for the workspace reader, with the expressions the reader
//! grammar admits.
use super::*;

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
    /// A test could not be answered, such as `-empty` on a folder that cannot
    /// be listed; the run then fails as `find` does.
    failed: bool,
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
                Kind::Dir => match self.ctx.fs.list(path) {
                    Ok(entries) => entries.is_empty(),
                    Err(reason) => {
                        self.output.error(&format!("find: '{shown}': {reason}"));
                        self.failed = true;
                        false
                    }
                },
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
                self.output.overflow |= run.overflow;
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
pub(crate) fn find(words: &[String], ctx: &Ctx<'_>) -> Output {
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
        failed: false,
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
        finder.output.overflow |= run.overflow;
        finder.output.out(&run.stdout);
        finder.output.stderr.extend_from_slice(&run.stderr);
        failed |= run.status != 0;
    }
    failed |= finder.failed;
    let mut output = finder.output;
    output.status = i32::from(failed);
    output
}
