//! What a program launch read from configuration would do, without running it.
//!
//! An MCP server names a program and its arguments; a hook names a shell
//! command. Both reach a POSIX shell script the same way: directly, through
//! `env` (including a `-S` split string), through privilege wrappers in any
//! order, or through a shell's `-c` inside another script. The script then
//! runs the pipeline screen the pre-tool hook applies to an agent's shell
//! commands, so downloaded code and environment exfiltration are named the
//! same way everywhere. Windows `cmd /c` and PowerShell scripts are not read.

use crate::parser_segments::{shell_tokens, split_pipelines_including_background};
use crate::parser_wrappers::PRIVILEGE_WRAPPERS;
use crate::pretool::pipe_attacks::{pipe_attacks, ENVIRONMENT_EXFILTRATION, REMOTE_CODE};
use crate::{parse_command, CommandModelRequestV1};

#[cfg(test)]
#[path = "launch_screen_tests.rs"]
mod tests;

/// What one launch would do.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LaunchRisk {
    pub remote_code: bool,
    pub environment_exfiltration: bool,
    pub privileged: bool,
}

const SHELLS: &[&str] = &[
    "ash", "bash", "dash", "fish", "ksh", "ksh93", "mksh", "sh", "zsh",
];
const PRIVILEGE_VALUE_OPTIONS: &[&str] = &[
    "-C", "-D", "-U", "-g", "-h", "-p", "-r", "-t", "-u", "--chdir", "--group", "--user",
];
const ENV_VALUE_OPTIONS: &[&str] = &["-C", "-u", "--chdir", "--unset"];
const SHELL_VALUE_OPTIONS: &[&str] = &["+O", "+o", "-O", "-o", "--init-file", "--rcfile"];
/// Scripts parsed for one launch, nested or side by side. A launch that
/// nests deeper than this keeps what was found so far.
const MAX_SCRIPTS: usize = 16;
/// Wrappers unwrapped before one program, so a crafted chain stays bounded.
const MAX_WRAPPERS: usize = 32;

/// The risk of launching `argv[0]` with the rest as its arguments.
pub fn screen_argv(argv: &[String]) -> LaunchRisk {
    let mut screen = Screen::default();
    screen.argv(argv);
    screen.risk
}

/// The risk of running `script` with `sh -c`.
pub fn screen_script(script: &str) -> LaunchRisk {
    let mut screen = Screen::default();
    screen.script(script, &[]);
    screen.risk
}

#[derive(Default)]
struct Screen {
    risk: LaunchRisk,
    scripts: usize,
}

impl Screen {
    fn argv(&mut self, argv: &[String]) -> Vec<String> {
        let mut argv = after_assignments(argv).to_vec();
        for _ in 0..MAX_WRAPPERS {
            if let Some(next) = after_env(&argv) {
                argv = next;
            } else if let Some(next) = after_privilege(&argv) {
                self.risk.privileged = true;
                // `sudo` runs `VAR=value` words before the program as assignments.
                argv = after_assignments(&next).to_vec();
            } else {
                break;
            }
        }
        if let Some(script) = shell_script(&argv) {
            self.script(script, &argv);
        }
        argv
    }

    fn script(&mut self, script: &str, shell: &[String]) {
        if self.scripts >= MAX_SCRIPTS {
            return;
        }
        self.scripts += 1;
        let Ok(model) = parse_command(&shell_request(script)) else {
            return;
        };
        for attack in pipe_attacks(&model) {
            self.risk.remote_code |= attack == REMOTE_CODE;
            self.risk.environment_exfiltration |= attack == ENVIRONMENT_EXFILTRATION;
        }
        self.risk.privileged |= model.segments.iter().any(|segment| {
            segment
                .executable
                .as_deref()
                .is_some_and(is_privilege_wrapper)
                || segment
                    .wrapper_chain
                    .iter()
                    .any(|wrapper| is_privilege_wrapper(wrapper))
        });
        // A nested shell launch leaves the model uncertain and without
        // segments, so each command is split from the raw script, as the
        // pipeline screen does.
        let preserve_backslash = cfg!(windows);
        let chars: Vec<char> = script.chars().collect();
        let commands = match split_pipelines_including_background(script, preserve_backslash) {
            Ok(commands) => commands,
            Err("command_redirect_not_yet_supported") => {
                // Only for locating segment boundaries. Keep offsets into the
                // original script so each launch sees its own output path.
                let mut masked = chars.clone();
                for redirect in crate::command_structure::extract_command_redirects(script, &[]) {
                    if matches!(redirect.operator.as_str(), ">" | "1>" | ">>" | "1>>") {
                        masked[redirect.start..redirect.end].fill('_');
                    }
                }
                let Ok(commands) = split_pipelines_including_background(
                    &masked.iter().collect::<String>(),
                    preserve_backslash,
                ) else {
                    return;
                };
                commands
            }
            Err(_) => return,
        };
        // Each possible directory has its own history. Never match across branches.
        let mut paths = vec![(std::path::PathBuf::new(), std::collections::BTreeSet::new())];
        let interpreter = shell.first().map_or("sh", |exe| program(exe));
        let mut pipeline = crate::command_model::PipelineOptions::for_shell(interpreter);
        if interpreter == "bash" {
            pipeline.update("set", &shell[1..]);
        }
        let mut commands = commands.into_iter().peekable();
        while let Some(command) = commands.next() {
            let text: String = chars[command.start..command.end].iter().collect();
            let redirects = crate::command_structure::extract_command_redirects(&text, &[]);
            let words = if redirects.is_empty() {
                shell_tokens(&text, preserve_backslash)
            } else {
                Ok(
                    crate::command_segment_parsing::shell_tokens_without_redirects(
                        &text, 0, &redirects,
                    ),
                )
            };
            if let Ok(words) = words {
                let argv = self.argv(&words);
                if let Some((exe, args)) = argv.split_first() {
                    let name = program(exe);
                    let mut tail = chars[command.end..]
                        .iter()
                        .skip_while(|c| c.is_whitespace());
                    let background = tail.next() == Some(&'&') && tail.next() != Some(&'&');
                    let parent = !background
                        && (command.pipeline_index == 0
                            || pipeline.last_in_parent()
                            || pipeline.uncertain)
                        && commands
                            .peek()
                            .is_none_or(|next| next.group_index != command.group_index);
                    let conditional =
                        crate::command_model::PipelineOptions::conditional(&chars, command.start);
                    if parent {
                        pipeline.observe(name, args, conditional);
                    }
                    if name == "cd" {
                        if !parent {
                            continue;
                        }
                        if let [dir] = args {
                            let original = paths.len();
                            if conditional || (command.pipeline_index != 0 && pipeline.uncertain) {
                                // Bound branching for a long sequence of conditional changes.
                                paths.extend_from_within(..original.min(16 - original));
                            }
                            for (cwd, _) in &mut paths[..original] {
                                *cwd = download_path(cwd, dir);
                            }
                        } else {
                            paths.clear();
                            paths.push(Default::default());
                        }
                        continue;
                    }
                    let downloaded = |path: &str| {
                        paths
                            .iter()
                            .any(|(cwd, files)| files.contains(&download_path(cwd, path)))
                    };
                    self.risk.remote_code |= (exe.contains('/') && downloaded(exe))
                        || if SHELLS.contains(&name) {
                            shell_file(args).is_some_and(downloaded)
                        } else {
                            runs_download(name, args, downloaded)
                        };
                    if matches!(name, "curl" | "wget")
                        && args.iter().any(|w| {
                            w.split_once("://").is_some_and(|(scheme, host)| {
                                !host.is_empty()
                                    && (scheme.eq_ignore_ascii_case("https")
                                        || scheme.eq_ignore_ascii_case("http"))
                            })
                        })
                    {
                        let mut record = |file: &str| {
                            for (cwd, files) in &mut paths {
                                files.insert(download_path(cwd, file));
                            }
                        };
                        for redirect in redirects {
                            if matches!(redirect.operator.as_str(), ">" | "1>" | ">>" | "1>>") {
                                record(&redirect.target);
                            }
                        }
                        let flags = if name == "curl" {
                            ["-o", "--output"]
                        } else {
                            ["-O", "--output-document"]
                        };
                        for (i, arg) in args.iter().enumerate() {
                            let path = if flags.contains(&arg.as_str()) {
                                args.get(i + 1).map(String::as_str)
                            } else {
                                arg.strip_prefix(flags[1])
                                    .and_then(|s| s.strip_prefix('='))
                                    .or_else(|| arg.strip_prefix(flags[0]))
                            };
                            if let Some(file) = path.filter(|p| !p.is_empty() && *p != "-") {
                                record(file);
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Check every executable operand, including modules loaded before the main script.
fn runs_download(name: &str, args: &[String], downloaded: impl Fn(&str) -> bool) -> bool {
    let name = if name
        .strip_prefix("python3.")
        .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
    {
        "python3"
    } else {
        name
    };
    if !matches!(name, "python" | "python3" | "node" | "nodejs" | "ruby") {
        return false;
    }
    let mut words = args.iter().map(String::as_str);
    let mut preload = false;
    let mut inline = false;
    let mut local_modules = true;
    while let Some(word) = words.next() {
        let (flag, attached) = word
            .split_once('=')
            .map_or((word, None), |(f, v)| (f, Some(v)));
        match (name, flag) {
            (_, "--") => return preload || (!inline && words.next().is_some_and(downloaded)),
            (_, "-") => return preload,
            (
                "node" | "nodejs",
                "-r" | "--require" | "--import" | "--loader" | "--experimental-loader",
            )
            | ("ruby", "-r") => {
                preload |= attached.or_else(|| words.next()).is_some_and(&downloaded);
            }
            ("ruby", w) if w.starts_with("-r") => preload |= downloaded(&word[2..]),
            ("python" | "python3", "-W" | "-X" | "--check-hash-based-pycs")
            | (
                "node" | "nodejs",
                "--input-type" | "--conditions" | "-C" | "--env-file" | "--env-file-if-exists",
            )
            | ("ruby", "-I" | "-E" | "-C" | "-F") => {
                if attached.is_none() {
                    words.next();
                }
            }
            ("python" | "python3", w) if w.starts_with('-') && !w.starts_with("--") => {
                for (i, flag) in word.char_indices().skip(1) {
                    match flag {
                        'I' | 'P' => local_modules = false,
                        'c' => return false,
                        'W' | 'X' => {
                            if i + 1 == word.len() {
                                words.next();
                            }
                            break;
                        }
                        'm' => {
                            let module = if i + 1 == word.len() {
                                words.next().unwrap_or_default()
                            } else {
                                &word[i + 1..]
                            };
                            // Bound prefix expansion before deriving package initializers.
                            return local_modules
                                && module.len() <= 4096
                                && module.split('.').take(129).count() <= 128
                                && crate::browser_download_ledger::module_files(module)
                                    .iter()
                                    .any(|p| downloaded(p));
                        }
                        _ => {}
                    }
                }
            }
            ("node" | "nodejs", "-e" | "--eval" | "-p" | "--print") | ("ruby", "-e") => {
                inline = true;
                if attached.is_none() {
                    words.next();
                }
            }
            ("node" | "nodejs", "-c" | "--check") | ("ruby", "-c") => return false,
            (_, w) if !w.starts_with('-') => return preload || (!inline && downloaded(word)),
            _ => {}
        }
    }
    preload
}

fn shell_file(args: &[String]) -> Option<&str> {
    let mut words = args.iter().map(String::as_str);
    while let Some(word) = words.next() {
        if word == "--" {
            return words.next();
        }
        if SHELL_VALUE_OPTIONS.contains(&word) {
            let value = words.next()?;
            if word == "-o" && value == "noexec" {
                return None;
            }
        } else if matches!(word, "--command" | "--noexec") || word.starts_with("--command=") {
            return None;
        } else if word.starts_with("--") || word.starts_with('+') {
            continue;
        } else if let Some(flags) = word.strip_prefix('-') {
            if flags.is_empty() || flags.contains(['c', 's', 'n']) {
                return None;
            }
        } else {
            return Some(word);
        }
    }
    None
}

fn download_path(cwd: &std::path::Path, file: &str) -> std::path::PathBuf {
    let mut path = cwd.to_owned();
    for part in std::path::Path::new(file).components() {
        use std::path::Component;
        match part {
            Component::CurDir => (),
            Component::ParentDir if path.file_name().is_some() => {
                path.pop();
            }
            _ => path.push(part),
        }
    }
    path
}

fn shell_request(script: &str) -> CommandModelRequestV1 {
    CommandModelRequestV1 {
        command: script.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    }
}

/// The program name without its directory or a Windows `.exe` suffix.
fn program(word: &str) -> &str {
    let name = word.rsplit(['/', '\\']).next().unwrap_or(word);
    match name.len().checked_sub(4) {
        Some(stem) if name.is_char_boundary(stem) && name[stem..].eq_ignore_ascii_case(".exe") => {
            &name[..stem]
        }
        _ => name,
    }
}

fn is_privilege_wrapper(word: &str) -> bool {
    PRIVILEGE_WRAPPERS.contains(&program(word))
}

fn after_assignments(argv: &[String]) -> &[String] {
    let start = argv
        .iter()
        .position(|word| !is_assignment(word))
        .unwrap_or(argv.len());
    &argv[start..]
}

/// The words a leading `env` runs, after its options and assignments. A
/// `-S` split string is split into words in place, as `env` does.
fn after_env(argv: &[String]) -> Option<Vec<String>> {
    if argv.first().map(|word| program(word)) != Some("env") {
        return None;
    }
    let mut index = 1;
    while let Some(word) = argv.get(index) {
        let split = if word == "-S" || word == "--split-string" {
            Some((argv.get(index + 1).map_or("", String::as_str), index + 2))
        } else if let Some(value) = word.strip_prefix("--split-string=") {
            Some((value, index + 1))
        } else {
            word.strip_prefix("-S")
                .filter(|value| !value.is_empty())
                .map(|value| (value, index + 1))
        };
        if let Some((value, next)) = split {
            let mut words = vec!["env".to_owned()];
            words.extend(shell_tokens(value, false).unwrap_or_default());
            words.extend_from_slice(argv.get(next..).unwrap_or_default());
            return Some(words);
        }
        if word == "--" {
            index += 1;
            break;
        }
        if ENV_VALUE_OPTIONS.contains(&word.as_str()) {
            index += 2;
        } else if word.starts_with('-') || is_assignment(word) {
            index += 1;
        } else {
            break;
        }
    }
    Some(argv.get(index..).unwrap_or_default().to_vec())
}

/// The words a leading privilege wrapper runs, after its options.
fn after_privilege(argv: &[String]) -> Option<Vec<String>> {
    if !is_privilege_wrapper(argv.first()?) {
        return None;
    }
    let mut index = 1;
    while let Some(word) = argv.get(index) {
        if word == "--" {
            index += 1;
            break;
        }
        if PRIVILEGE_VALUE_OPTIONS.contains(&word.as_str()) {
            index += 2;
        } else if word.starts_with('-') {
            index += 1;
        } else {
            break;
        }
    }
    Some(argv.get(index..).unwrap_or_default().to_vec())
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        name.chars()
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// The script a shell launch runs with `-c` (or fish's `--command`).
fn shell_script(argv: &[String]) -> Option<&str> {
    if !SHELLS.contains(&program(argv.first()?)) {
        return None;
    }
    let mut runs_script = false;
    let mut words = argv[1..].iter().map(String::as_str);
    while let Some(word) = words.next() {
        if word == "--command" {
            return words.next();
        }
        if let Some(script) = word.strip_prefix("--command=") {
            return Some(script);
        }
        if word == "--" {
            break;
        }
        if SHELL_VALUE_OPTIONS.contains(&word) {
            words.next();
        } else if word.starts_with("--") {
            continue;
        } else if let Some(cluster) = word.strip_prefix('-').filter(|cluster| !cluster.is_empty()) {
            runs_script |= cluster.contains('c');
        } else if word.starts_with('+') && word.len() > 1 {
            continue;
        } else {
            return runs_script.then_some(word);
        }
    }
    if runs_script {
        words.next()
    } else {
        None
    }
}
