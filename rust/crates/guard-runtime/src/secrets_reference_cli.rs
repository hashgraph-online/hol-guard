//! `hol-guard secrets metadata|set|delete|exec`: guarded secret references (`guard-secret://`).
//!
//! The Python CLI finds this runtime and hands every word here. This module parses the arguments,
//! runs the `secret-store` and `secret-exec` operations in process and prints the answer. A value
//! is read only from standard input, with echo off at a terminal, and never printed: every answer
//! carries metadata and digests only.

use std::collections::HashSet;
use std::fs;
use std::io::{IsTerminal, Read, Write};
use std::path::Path;

use serde_json::{json, Map, Value};

use crate::{secret_command, secret_exec, secret_store_platform};

#[cfg(test)]
#[path = "secrets_reference_cli_tests.rs"]
mod tests;

pub(crate) const COMMAND: &str = "secrets";

const USAGE: &str = "usage: hol-guard secrets {metadata,set,delete,import-env,exec} ...";

const HELP: &str = "usage: hol-guard secrets {metadata,set,delete,import-env,exec} ...

Manage guarded secret references.

commands:
  metadata REFERENCE           Show metadata for a secret reference
  set REFERENCE                Store a secret in the native secure store
      --value-stdin            Read the value from standard input without echoing it
  delete REFERENCE             Delete a native secret reference
  import-env --file PATH       Import local dotenv keys directly into the native store
      --scope SCOPE            Scope for every imported key (default: default)
  exec REFERENCE PROGRAM [ARGS ...]
                               Run one child with a bound secret sink. Options go before PROGRAM:
      --sink {environment,stdin}
      --name NAME              Environment variable name for the environment sink
      --approval-binding DIGEST, --process-digest DIGEST, --workspace-digest DIGEST,
      --purpose TEXT, --policy-digest DIGEST, --extension-digest DIGEST (all required)
      --version VERSION

options:
  -h, --help                   show this help message and exit
  --json                       Print the native response as JSON
";

const SINKS: [&str; 2] = ["environment", "stdin"];

/// The `exec` options that take a value, and whether each is required.
const EXEC_OPTIONS: [(&str, bool); 9] = [
    ("--sink", true),
    ("--name", false),
    ("--approval-binding", true),
    ("--process-digest", true),
    ("--workspace-digest", true),
    ("--purpose", true),
    ("--policy-digest", true),
    ("--extension-digest", true),
    ("--version", false),
];

#[derive(Debug, PartialEq)]
enum Action {
    Metadata,
    Delete,
    Set { value_stdin: bool },
    ImportEnv { file: String, scope: String },
    Exec(Box<Exec>),
}

#[derive(Debug, PartialEq)]
struct Exec {
    program: String,
    args: Vec<String>,
    options: Map<String, Value>,
}

#[derive(Debug, PartialEq)]
struct Command {
    json: bool,
    reference: String,
    action: Action,
}

#[derive(Debug, PartialEq)]
enum Parsed {
    Help,
    Run(Command),
}

/// Run `secrets` with the arguments after it; the process exit code.
pub(crate) fn run(argv: &[String]) -> i32 {
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    let code = match parse(argv) {
        Ok(Parsed::Help) => {
            let _ = out.write_all(HELP.as_bytes());
            0
        }
        Ok(Parsed::Run(command)) => {
            let answer = execute(&command, std::io::stdin().is_terminal());
            respond(answer, command.json, &mut out, &mut err)
        }
        Err(message) => {
            let _ = writeln!(err, "{USAGE}");
            let _ = writeln!(err, "hol-guard secrets: error: {message}");
            2
        }
    };
    match out.flush() {
        Ok(()) => code,
        Err(_) => 2,
    }
}

fn parse(argv: &[String]) -> Result<Parsed, String> {
    let mut words = argv.iter();
    let mut json = false;
    let mut value_stdin = false;
    let mut positionals: Vec<String> = Vec::new();
    let mut options = Map::new();
    let mut command: Option<&str> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut import_file: Option<String> = None;
    let mut import_scope = "default".to_owned();
    while let Some(word) = words.next() {
        let is_exec = command == Some("exec");
        // Everything after `exec REFERENCE PROGRAM` is the child's own arguments.
        if is_exec && positionals.len() == 2 {
            rest.push(word.clone());
            rest.extend(words.by_ref().cloned());
            break;
        }
        if word == "-h" || word == "--help" {
            return Ok(Parsed::Help);
        }
        let (name, inline) = match word.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value.to_owned())),
            _ => (word.as_str(), None),
        };
        if !(name.starts_with('-') && name.len() > 1) {
            if command.is_none() {
                command = Some(match word.as_str() {
                    "metadata" => "metadata",
                    "set" => "set",
                    "delete" => "delete",
                    "import-env" => "import-env",
                    "exec" => "exec",
                    other => return Err(format!("argument command: invalid choice: '{other}'")),
                });
            } else {
                positionals.push(word.clone());
            }
            continue;
        }
        match name {
            "--json" if inline.is_none() => json = true,
            "--value-stdin" if inline.is_none() && command == Some("set") => value_stdin = true,
            "--file" if command == Some("import-env") => {
                import_file = Some(match inline {
                    Some(value) => value,
                    None => words
                        .next()
                        .ok_or_else(|| "argument --file: expected one argument".to_owned())?
                        .clone(),
                });
            }
            "--scope" if command == Some("import-env") => {
                import_scope = match inline {
                    Some(value) => value,
                    None => words
                        .next()
                        .ok_or_else(|| "argument --scope: expected one argument".to_owned())?
                        .clone(),
                };
            }
            _ if is_exec && EXEC_OPTIONS.iter().any(|(option, _)| *option == name) => {
                let value = match inline {
                    Some(value) => value,
                    None => match words.next() {
                        Some(value) if !(value.starts_with('-') && value.len() > 1) => {
                            value.clone()
                        }
                        _ => return Err(format!("argument {name}: expected one argument")),
                    },
                };
                options.insert(name.to_owned(), Value::String(value));
            }
            _ => return Err(format!("unrecognized arguments: {word}")),
        }
    }
    let Some(command) = command else {
        return Err("the following arguments are required: command".to_owned());
    };
    if command == "import-env" {
        if !positionals.is_empty() {
            return Err(format!("unrecognized arguments: {}", positionals.join(" ")));
        }
        let file =
            import_file.ok_or_else(|| "the following arguments are required: --file".to_owned())?;
        if import_scope.is_empty() {
            return Err("argument --scope: value must not be empty".to_owned());
        }
        return Ok(Parsed::Run(Command {
            json,
            reference: String::new(),
            action: Action::ImportEnv {
                file,
                scope: import_scope,
            },
        }));
    }
    let wanted = if command == "exec" { 2 } else { 1 };
    if positionals.len() < wanted {
        let missing = if positionals.is_empty() {
            "reference"
        } else {
            "program"
        };
        return Err(format!("the following arguments are required: {missing}"));
    }
    if positionals.len() > wanted {
        return Err(format!(
            "unrecognized arguments: {}",
            positionals[wanted..].join(" ")
        ));
    }
    let reference = positionals[0].clone();
    let action = match command {
        "metadata" => Action::Metadata,
        "delete" => Action::Delete,
        "set" => Action::Set { value_stdin },
        _ => Action::Exec(Box::new(exec(positionals[1].clone(), rest, options)?)),
    };
    Ok(Parsed::Run(Command {
        json,
        reference,
        action,
    }))
}

fn exec(program: String, args: Vec<String>, options: Map<String, Value>) -> Result<Exec, String> {
    let missing: Vec<&str> = EXEC_OPTIONS
        .iter()
        .filter(|(option, required)| *required && !options.contains_key(*option))
        .map(|(option, _)| *option)
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "the following arguments are required: {}",
            missing.join(", ")
        ));
    }
    let sink = options.get("--sink").and_then(Value::as_str).unwrap_or("");
    if !SINKS.contains(&sink) {
        return Err(format!(
            "argument --sink: invalid choice: '{sink}' (choose from 'environment', 'stdin')"
        ));
    }
    Ok(Exec {
        program,
        args,
        options,
    })
}

/// The native answer for `command`. `terminal` says whether standard input is a terminal.
fn execute(command: &Command, terminal: bool) -> Value {
    let reference = command.reference.as_str();
    match &command.action {
        Action::Metadata | Action::Delete => {
            let name = if command.action == Action::Metadata {
                "metadata"
            } else {
                "delete"
            };
            let request = json!({"command": name, "reference": reference});
            secret_command::run_command(request.to_string().as_bytes())
        }
        Action::Set { value_stdin } if *value_stdin && terminal => {
            secret_command::run_prompt(reference)
        }
        Action::Set { .. } => secret_command::run_stdin_value(reference),
        Action::ImportEnv { file, scope } => import_env(Path::new(file), scope),
        Action::Exec(exec) => {
            // The request is the reviewed binding; the resident refuses it until it holds one.
            let _request = exec_request(reference, exec);
            secret_exec::unavailable()
        }
    }
}

fn import_env(path: &Path, scope: &str) -> Value {
    const MAX_ENV_FILE_BYTES: u64 = 1_048_576;
    let Ok(mut file) = fs::File::open(path) else {
        return json!({"ok": false, "error": "env_file_unreadable"});
    };
    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return json!({"ok": false, "error": "env_file_unreadable"});
    }
    let mut bytes = Vec::new();
    if Read::by_ref(&mut file)
        .take(MAX_ENV_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return json!({"ok": false, "error": "env_file_unreadable"});
    }
    if bytes.len() as u64 > MAX_ENV_FILE_BYTES {
        return json!({"ok": false, "error": "env_file_too_large"});
    }
    let Ok(text) = String::from_utf8(bytes) else {
        return json!({"ok": false, "error": "env_file_not_utf8"});
    };
    let mut entries = Vec::new();
    let mut names = HashSet::new();
    for (line_number, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((key, value)) = line.split_once('=') else {
            return json!({"ok": false, "error": format!("env_file_invalid_line_{}", line_number + 1)});
        };
        let key = key.trim();
        if !key
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            || value.trim().is_empty()
        {
            return json!({"ok": false, "error": format!("env_file_invalid_line_{}", line_number + 1)});
        }
        if !names.insert(key.to_owned()) {
            return json!({"ok": false, "error": format!("env_file_duplicate_key_{}", line_number + 1)});
        }
        let Some(value) = parse_env_value(value) else {
            return json!({"ok": false, "error": format!("env_file_invalid_line_{}", line_number + 1)});
        };
        entries.push((key.to_owned(), value.to_owned()));
    }
    if entries.is_empty() {
        return json!({"ok": false, "error": "env_file_empty"});
    }
    let mut prepared = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        let reference = format!("guard-secret://native/{scope}/{key}#value");
        let Ok(reference) = crate::secret_reference::SecretReference::parse(&reference) else {
            return json!({"ok": false, "error": "env_reference_invalid"});
        };
        let account = reference.canonical_digest();
        let Ok(previous) = secret_store_platform::read(&account) else {
            return json!({"ok": false, "error": "env_import_failed"});
        };
        prepared.push((
            key,
            reference,
            account,
            value,
            previous.map(|secret| secret.expose().to_owned()),
        ));
    }
    let mut written: Vec<(String, Option<String>)> = Vec::with_capacity(prepared.len());
    for (key, _reference, account, value, previous) in &prepared {
        if secret_store_platform::write(account, value).is_err() {
            let mut recovery_failed = Vec::new();
            let mut restore =
                |restore_account: &str, restore_value: &Option<String>, label: &str| {
                    let result = match restore_value {
                        Some(previous) => secret_store_platform::write(restore_account, previous),
                        None => secret_store_platform::delete(restore_account),
                    };
                    if result.is_err() {
                        recovery_failed.push(label.to_owned());
                    }
                };
            restore(account, previous, key);
            for (written_account, written_previous) in written.iter().rev() {
                restore(written_account, written_previous, written_account);
            }
            if !recovery_failed.is_empty() {
                return json!({"ok": false, "error": "env_import_partial", "failed_key": key, "recovery_failed": recovery_failed});
            }
            return json!({"ok": false, "error": "env_import_failed", "failed_key": key});
        }
        written.push((account.clone(), previous.clone()));
    }
    let imported: Vec<Value> = prepared
        .iter()
        .map(|(key, reference, _, _, _)| json!({"name": key, "reference": reference.to_string()}))
        .collect();
    json!({"ok": true, "imported": imported, "count": imported.len()})
}

fn parse_env_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let value = if matches!(trimmed.as_bytes().first(), Some(b'\'' | b'"')) {
        let quote = trimmed.as_bytes()[0] as char;
        let mut decoded = String::new();
        let mut escaped = false;
        let mut closing = None;
        for (index, character) in trimmed[1..].char_indices() {
            if escaped {
                decoded.push(match character {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    '\\' => '\\',
                    '"' => '"',
                    _ => return None,
                });
                escaped = false;
            } else if character == '\\' && quote == '"' {
                escaped = true;
            } else if character == quote {
                closing = Some(index + 1);
                break;
            } else {
                decoded.push(character);
            }
        }
        if escaped {
            return None;
        }
        let closing = closing?;
        let rest = trimmed[closing + 1..].trim_start();
        if !(rest.is_empty() || rest.starts_with('#')) {
            return None;
        }
        decoded
    } else {
        trimmed
            .split_once(" #")
            .map_or(trimmed, |(value, _)| value.trim_end())
            .to_owned()
    };
    if value.is_empty()
        || value.len() > secret_store_platform::MAX_SECRET_BYTES
        || value.chars().any(char::is_control)
    {
        return None;
    }
    Some(value)
}

/// The `secret-exec` request an `exec` command names.
fn exec_request(reference: &str, exec: &Exec) -> Value {
    let option = |name: &str| {
        exec.options
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let mut broker = json!({
        "schema": "guard.secret-broker-request.v1",
        "operation": "materialize",
        "reference": reference,
        "capability": "secret.resolve",
        "sink": option("--sink"),
        "destination": option("--name"),
        "process_digest": option("--process-digest"),
        "workspace_digest": option("--workspace-digest"),
        "purpose": option("--purpose"),
        "policy_digest": option("--policy-digest"),
        "extension_digest": option("--extension-digest"),
    });
    if let (Some(version), Some(broker)) = (exec.options.get("--version"), broker.as_object_mut()) {
        broker.insert("version".to_owned(), version.clone());
    }
    json!({
        "broker": broker,
        "program": exec.program,
        "args": exec.args,
        "approval_binding": option("--approval-binding"),
    })
}

fn respond(answer: Value, json: bool, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let Value::Object(answer) = answer else {
        return refuse("secret_store_invalid_response", json, out, err);
    };
    if answer.get("ok") != Some(&Value::Bool(true)) {
        let code = match answer.get("error") {
            Some(Value::String(code)) if !code.is_empty() => code.clone(),
            _ => "secret_store_failed".to_owned(),
        };
        return refuse(&code, json, out, err);
    }
    if json {
        let _ = writeln!(out, "{}", Value::Object(answer));
    } else {
        let _ = out.write_all(render(&answer).as_bytes());
    }
    0
}

fn refuse(code: &str, json: bool, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let message = "The native secret operation was refused.";
    if json {
        let error = json!({"code": code, "message": message});
        let _ = writeln!(out, "{}", json!({"ok": false, "error": error}));
    } else {
        let _ = writeln!(err, "{code}: {message}");
    }
    2
}

fn text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "None".to_owned(),
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
    }
}

fn with_newline(value: &str) -> String {
    if value.ends_with('\n') {
        value.to_owned()
    } else {
        format!("{value}\n")
    }
}

fn render(answer: &Map<String, Value>) -> String {
    if let Some(count) = answer.get("count").and_then(Value::as_u64) {
        return format!(
            "Imported {count} secret reference{} into the native store.\n",
            if count == 1 { "" } else { "s" }
        );
    }
    if answer.contains_key("status") && answer.contains_key("stdout") {
        let mut shown = format!("Child exited with status {}.\n", text(answer.get("status")));
        for stream in ["stdout", "stderr"] {
            match answer.get(stream) {
                Some(Value::String(output)) if !output.is_empty() => {
                    shown.push_str(&with_newline(output));
                }
                _ => {}
            }
        }
        return shown;
    }
    if answer.get("deleted") == Some(&Value::Bool(true)) {
        return format!("Deleted {}.\n", text(answer.get("reference")));
    }
    let state = match answer.get("state") {
        Some(Value::String(state)) if !state.is_empty() => state.clone(),
        _ => "updated".to_owned(),
    };
    format!("{}: {state}.\n", text(answer.get("reference")))
}
