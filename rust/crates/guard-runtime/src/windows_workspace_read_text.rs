//! The line tools of the workspace reader: `sed -n`, `wc`, `cat`, `nl`,
//! `head`, `tail`, `sort`, `uniq`, `ls`, `echo`, `basename` and `dirname`,
//! each with only the options the reader grammar admits.
use super::{lines, Ctx, Kind, Output};

pub(super) fn tool(program: &str, words: &[String], stdin: &[u8], ctx: &Ctx<'_>) -> Output {
    match program {
        "sed" => sed(words, stdin, ctx),
        "wc" => wc(words, stdin, ctx),
        "cat" => cat(words, stdin, ctx, false),
        "nl" => cat(words, stdin, ctx, true),
        "head" | "tail" => head_tail(program == "head", words, stdin, ctx),
        "sort" => sort(words, stdin, ctx),
        "uniq" => uniq(words, stdin, ctx),
        "ls" => ls(words, ctx),
        "echo" => {
            let mut output = Output::default();
            output.line(&words.join(" "));
            output
        }
        "basename" | "dirname" => {
            let mut output = Output::default();
            let word = words.first().map(String::as_str).unwrap_or(".");
            output.line(&if program == "basename" {
                basename(word)
            } else {
                dirname(word)
            });
            output
        }
        _ => {
            let mut output = Output::default();
            output.error(&format!("{program}: not a reader Guard runs"));
            output.status = 127;
            output
        }
    }
}

fn basename(word: &str) -> String {
    let trimmed = word.trim_end_matches('/');
    if trimmed.is_empty() {
        return if word.is_empty() {
            String::new()
        } else {
            "/".to_owned()
        };
    }
    trimmed.rsplit('/').next().unwrap_or(trimmed).to_owned()
}

fn dirname(word: &str) -> String {
    let trimmed = word.trim_end_matches('/');
    match trimmed.rfind('/') {
        None => ".".to_owned(),
        Some(0) => "/".to_owned(),
        Some(index) => trimmed[..index].trim_end_matches('/').to_owned(),
    }
}

/// `sed -n` with `Np`, `N,Mp` and `$` addresses, over all inputs as one stream.
fn sed(words: &[String], stdin: &[u8], ctx: &Ctx<'_>) -> Output {
    let mut output = Output::default();
    let mut scripts = Vec::new();
    let mut files = Vec::new();
    let mut iter = words.iter();
    while let Some(word) = iter.next() {
        match word.as_str() {
            "-n" => {}
            "-e" => scripts.extend(iter.next().cloned()),
            _ if scripts.is_empty() => scripts.push(word.clone()),
            _ => files.push(word.clone()),
        }
    }
    let mut stream = Vec::new();
    for (_, bytes) in ctx.inputs("sed", &files, stdin, &mut output) {
        stream.extend_from_slice(&bytes);
        if !bytes.is_empty() && !bytes.ends_with(b"\n") {
            stream.push(b'\n');
        }
    }
    let all = lines(&stream);
    let last = all.len();
    let address = |part: &str| {
        if part == "$" {
            Some(last)
        } else {
            part.parse::<usize>().ok()
        }
    };
    let ranges: Vec<(usize, usize)> = scripts
        .iter()
        .filter_map(|script| {
            let range = script.strip_suffix('p')?;
            let mut parts = range.split(',');
            let start = address(parts.next()?)?;
            let end = parts.next().map_or(Some(start), address)?;
            Some((start, end.max(start)))
        })
        .collect();
    for (index, line) in all.iter().enumerate() {
        let number = index + 1;
        for (start, end) in &ranges {
            if (*start..=*end).contains(&number) {
                output.out(line);
                output.out(b"\n");
            }
        }
    }
    output
}

fn wc(words: &[String], stdin: &[u8], ctx: &Ctx<'_>) -> Output {
    let mut output = Output::default();
    let mut which: Vec<char> = Vec::new();
    let mut files = Vec::new();
    for word in words {
        match word.as_str() {
            "-l" => which.push('l'),
            "-w" => which.push('w'),
            "-c" => which.push('c'),
            _ => files.push(word.clone()),
        }
    }
    if which.is_empty() {
        which = vec!['l', 'w', 'c'];
    }
    which.sort_by_key(|flag| "lwc".find(*flag));
    which.dedup();
    let inputs = ctx.inputs("wc", &files, stdin, &mut output);
    let count = |bytes: &[u8]| -> Vec<usize> {
        which
            .iter()
            .map(|flag| match flag {
                'l' => bytes.iter().filter(|byte| **byte == b'\n').count(),
                'w' => bytes
                    .split(|byte| byte.is_ascii_whitespace())
                    .filter(|word| !word.is_empty())
                    .count(),
                _ => bytes.len(),
            })
            .collect()
    };
    let mut rows: Vec<(Vec<usize>, String)> = inputs
        .iter()
        .map(|(name, bytes)| (count(bytes), name.clone()))
        .collect();
    if rows.len() > 1 {
        let total = (0..which.len())
            .map(|column| rows.iter().map(|row| row.0[column]).sum())
            .collect();
        rows.push((total, "total".to_owned()));
    }
    let width = if rows.len() > 1 || which.len() > 1 {
        rows.iter()
            .flat_map(|row| row.0.iter())
            .map(|value| value.to_string().len())
            .max()
            .unwrap_or(1)
    } else {
        0
    };
    for (counts, name) in rows {
        let mut text = counts
            .iter()
            .map(|value| format!("{value:>width$}"))
            .collect::<Vec<_>>()
            .join(" ");
        if !name.is_empty() {
            text.push(' ');
            text.push_str(&name);
        }
        output.line(&text);
    }
    output
}

/// `cat [-n]` and `nl`: numbering runs on across inputs.
fn cat(words: &[String], stdin: &[u8], ctx: &Ctx<'_>, nl: bool) -> Output {
    let mut output = Output::default();
    let number = nl || words.iter().any(|word| word == "-n");
    let files: Vec<String> = words.iter().filter(|word| *word != "-n").cloned().collect();
    let program = if nl { "nl" } else { "cat" };
    let mut count = 0;
    for (_, bytes) in ctx.inputs(program, &files, stdin, &mut output) {
        if !number {
            output.out(&bytes);
            continue;
        }
        for line in lines(&bytes) {
            if nl && line.is_empty() {
                output.out(b"       \n");
                continue;
            }
            count += 1;
            output.out(format!("{count:>6}\t").as_bytes());
            output.out(line);
            output.out(b"\n");
        }
    }
    output
}

fn head_tail(head: bool, words: &[String], stdin: &[u8], ctx: &Ctx<'_>) -> Output {
    let mut output = Output::default();
    let mut count = 10usize;
    let mut bytes_mode = false;
    let mut files = Vec::new();
    let mut iter = words.iter();
    while let Some(word) = iter.next() {
        match word.as_str() {
            "-n" => count = iter.next().and_then(|n| n.parse().ok()).unwrap_or(10),
            "-c" => {
                bytes_mode = true;
                count = iter.next().and_then(|n| n.parse().ok()).unwrap_or(10);
            }
            flag if flag.starts_with("-n") => count = flag[2..].parse().unwrap_or(10),
            flag if flag.starts_with('-') && flag.len() > 1 => {
                count = flag[1..].parse().unwrap_or(10)
            }
            _ => files.push(word.clone()),
        }
    }
    let program = if head { "head" } else { "tail" };
    let inputs = ctx.inputs(program, &files, stdin, &mut output);
    let many = inputs.len() > 1;
    for (index, (name, bytes)) in inputs.iter().enumerate() {
        if many {
            if index > 0 {
                output.out(b"\n");
            }
            output.line(&format!("==> {name} <=="));
        }
        if bytes_mode {
            let part = if head {
                &bytes[..count.min(bytes.len())]
            } else {
                &bytes[bytes.len().saturating_sub(count)..]
            };
            output.out(part);
            continue;
        }
        let all = lines(bytes);
        let picked = if head {
            &all[..count.min(all.len())]
        } else {
            &all[all.len().saturating_sub(count)..]
        };
        for (position, line) in picked.iter().enumerate() {
            output.out(line);
            let last_of_input =
                std::ptr::eq(*line, *all.last().unwrap_or(line)) && position + 1 == picked.len();
            if !last_of_input || bytes.ends_with(b"\n") {
                output.out(b"\n");
            }
        }
    }
    output
}

// Compare the leading decimal exactly, without rounding or allocating a key.
fn leading_number(line: &[u8]) -> (bool, &[u8], &[u8]) {
    let start = line
        .iter()
        .position(|byte| !matches!(*byte, b' ' | b'\t'))
        .unwrap_or(line.len());
    let line = &line[start..];
    let negative = line.starts_with(b"-");
    let digits = line.strip_prefix(b"-").unwrap_or(line);
    let end = digits
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let (whole, tail) = digits.split_at(end);
    let start = whole
        .iter()
        .position(|&byte| byte != b'0')
        .unwrap_or(whole.len());
    let whole = &whole[start..];
    let fraction = tail.strip_prefix(b".").unwrap_or_default();
    let end = fraction
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let fraction = &fraction[..end];
    let end = fraction
        .iter()
        .rposition(|&byte| byte != b'0')
        .map_or(0, |i| i + 1);
    let fraction = &fraction[..end];
    (
        negative && !(whole.is_empty() && fraction.is_empty()),
        whole,
        fraction,
    )
}

fn compare_numbers(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    let (negative_a, whole_a, fraction_a) = leading_number(a);
    let (negative_b, whole_b, fraction_b) = leading_number(b);
    let magnitude = || {
        whole_a
            .len()
            .cmp(&whole_b.len())
            .then_with(|| whole_a.cmp(whole_b))
            .then_with(|| fraction_a.cmp(fraction_b))
    };
    match (negative_a, negative_b) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (true, true) => magnitude().reverse(),
        (false, false) => magnitude(),
    }
}

fn sort(words: &[String], stdin: &[u8], ctx: &Ctx<'_>) -> Output {
    let mut output = Output::default();
    let mut flags = String::new();
    let mut files = Vec::new();
    for word in words {
        match word.strip_prefix('-') {
            Some(letters) if !letters.is_empty() => flags.push_str(letters),
            _ => files.push(word.clone()),
        }
    }
    let mut all: Vec<Vec<u8>> = Vec::new();
    for (_, bytes) in ctx.inputs("sort", &files, stdin, &mut output) {
        all.extend(lines(&bytes).into_iter().map(<[u8]>::to_vec));
    }
    let fold = flags.contains('f');
    let numeric = flags.contains('n');
    let key = |line: &Vec<u8>| -> Vec<u8> {
        if fold {
            line.to_ascii_uppercase()
        } else {
            line.clone()
        }
    };
    all.sort_by(|a, b| {
        let order = if numeric {
            compare_numbers(a, b)
        } else {
            std::cmp::Ordering::Equal
        };
        if numeric && flags.contains('u') {
            // Stable sort retains the first input row for equal numeric keys,
            // including reverse order; do not use the full line as a tie-break.
            if flags.contains('r') {
                order.reverse()
            } else {
                order
            }
        } else {
            order.then_with(|| key(a).cmp(&key(b)))
        }
    });
    if flags.contains('r') && !(numeric && flags.contains('u')) {
        all.reverse();
    }
    // `-u` keeps the first of each run of equal keys; with `-n` the key is
    // the leading number alone, so `1 a` and `1 b` are one line, as GNU sort
    // prints them.
    if flags.contains('u') && numeric {
        all.dedup_by(|a, b| compare_numbers(a, b).is_eq());
    } else if flags.contains('u') {
        all.dedup_by(|a, b| key(a) == key(b));
    }
    for line in all {
        output.out(&line);
        output.out(b"\n");
    }
    output
}

fn uniq(words: &[String], stdin: &[u8], ctx: &Ctx<'_>) -> Output {
    let mut output = Output::default();
    let has = |flag: &str| words.iter().any(|word| word == flag);
    let files: Vec<String> = words
        .iter()
        .filter(|word| !word.starts_with('-'))
        .cloned()
        .collect();
    let fold = has("-i");
    let mut groups: Vec<(Vec<u8>, usize)> = Vec::new();
    for (_, bytes) in ctx.inputs("uniq", &files, stdin, &mut output) {
        for line in lines(&bytes) {
            match groups.last_mut() {
                Some((first, count))
                    if (fold && first.eq_ignore_ascii_case(line)) || first == line =>
                {
                    *count += 1
                }
                _ => groups.push((line.to_vec(), 1)),
            }
        }
    }
    for (line, count) in groups {
        if (has("-d") && count < 2) || (has("-u") && count > 1) {
            continue;
        }
        if has("-c") {
            output.out(format!("{count:>7} ").as_bytes());
        }
        output.out(&line);
        output.out(b"\n");
    }
    output
}

/// `ls [-1aA] [names]`, one name per line as `ls` prints to a pipe.
fn ls(words: &[String], ctx: &Ctx<'_>) -> Output {
    let mut output = Output::default();
    let flags: String = words
        .iter()
        .filter_map(|word| word.strip_prefix('-'))
        .collect();
    let mut names: Vec<String> = words
        .iter()
        .filter(|word| !word.starts_with('-'))
        .cloned()
        .collect();
    if names.is_empty() {
        names.push(".".to_owned());
    }
    let many = names.len() > 1;
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    for name in &names {
        match ctx
            .fs
            .resolve(ctx.cwd, name)
            .and_then(|path| Some((ctx.fs.kind(&path)?, path)))
        {
            Some((Kind::File, _)) => files.push(name.clone()),
            Some((Kind::Dir, path)) => dirs.push((name.clone(), path)),
            None => {
                output.error(&format!(
                    "ls: cannot access '{name}': No such file or directory"
                ));
                output.status = 2;
            }
        }
    }
    files.sort();
    for file in &files {
        output.line(file);
    }
    for (index, (name, path)) in dirs.iter().enumerate() {
        if many {
            if index > 0 || !files.is_empty() {
                output.out(b"\n");
            }
            output.line(&format!("{name}:"));
        }
        if flags.contains('a') {
            output.line(".");
            output.line("..");
        }
        match ctx.fs.list(path) {
            Ok(entries) => {
                for (entry, _) in entries {
                    if entry.starts_with('.') && !flags.contains('a') && !flags.contains('A') {
                        continue;
                    }
                    output.line(&entry);
                }
            }
            Err(reason) => {
                output.error(&format!("ls: cannot open directory '{name}': {reason}"));
                output.status = 2;
            }
        }
    }
    output
}
