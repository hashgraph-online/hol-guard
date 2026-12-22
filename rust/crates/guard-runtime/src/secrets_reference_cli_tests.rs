use serde_json::{json, Value};

use super::{
    exec_request, execute, parse, parse_env_value, render, respond, Action, Command, Parsed,
};

fn words(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn command(items: &[&str]) -> Command {
    match parse(&words(items)) {
        Ok(Parsed::Run(command)) => command,
        other => panic!("{items:?} should parse: {other:?}"),
    }
}

const EXEC: [&str; 16] = [
    "--sink",
    "environment",
    "--name",
    "EXAMPLE_VAR",
    "--approval-binding",
    "b1",
    "--process-digest",
    "p1",
    "--workspace-digest",
    "w1",
    "--purpose",
    "deploy preview",
    "--policy-digest",
    "y1",
    "--extension-digest",
    "e1",
];

#[test]
fn a_reference_command_reads_its_flags_in_any_order() {
    let parsed = command(&["--json", "metadata", "guard-secret://native/app/example"]);
    assert!(parsed.json);
    assert_eq!(parsed.action, Action::Metadata);
    let parsed = command(&["set", "guard-secret://native/app/example", "--value-stdin"]);
    assert_eq!(parsed.action, Action::Set { value_stdin: true });
    assert_eq!(command(&["delete", "r", "--json"]).action, Action::Delete);
}

#[test]
fn dotenv_import_requires_a_local_file_and_scope_is_optional() {
    let parsed = command(&["import-env", "--file", "fixture.env"]);
    assert_eq!(
        parsed.action,
        Action::ImportEnv {
            file: "fixture.env".to_owned(),
            scope: "default".to_owned()
        }
    );
    let parsed = command(&["import-env", "--file=fixture.env", "--scope", "demo"]);
    assert_eq!(
        parsed.action,
        Action::ImportEnv {
            file: "fixture.env".to_owned(),
            scope: "demo".to_owned()
        }
    );
}

#[test]
fn dotenv_values_keep_quoted_hashes_and_drop_unquoted_comments() {
    assert_eq!(
        parse_env_value("plain-value # note"),
        Some("plain-value".to_owned())
    );
    assert_eq!(
        parse_env_value("\"value # kept\""),
        Some("value # kept".to_owned())
    );
    assert_eq!(
        parse_env_value("\"value\" # note"),
        Some("value".to_owned())
    );
    assert_eq!(
        parse_env_value("\"a\\\"b\" # note"),
        Some("a\"b".to_owned())
    );
    assert_eq!(parse_env_value(r#""a\\b""#), Some(r"a\b".to_owned()));
    assert_eq!(parse_env_value(r#""a\nb""#), None);
    assert_eq!(parse_env_value(r#""a\qb""#), None);
    assert_eq!(
        parse_env_value("\"value\" # \"x\""),
        Some("value".to_owned())
    );
    assert_eq!(parse_env_value("'value'"), Some("value".to_owned()));
    assert_eq!(parse_env_value("\"unmatched"), None);
}

#[test]
fn a_value_is_never_an_argument() {
    let error = parse(&words(&["set", "r", "inline-value"]));
    assert_eq!(
        error,
        Err("unrecognized arguments: inline-value".to_owned())
    );
    let error = parse(&words(&["set", "r", "--value=inline"]));
    assert_eq!(
        error,
        Err("unrecognized arguments: --value=inline".to_owned())
    );
    let error = parse(&words(&["metadata", "r", "--value-stdin"]));
    assert_eq!(
        error,
        Err("unrecognized arguments: --value-stdin".to_owned())
    );
}

#[test]
fn exec_options_go_before_the_program_and_the_rest_is_the_childs() {
    let mut items = vec!["exec"];
    items.extend(EXEC);
    items.extend(["--version=3", "r", "tool", "--json", "-x"]);
    let parsed = command(&items);
    assert!(!parsed.json, "--json after PROGRAM belongs to the child");
    let Action::Exec(exec) = parsed.action else {
        panic!("exec parses");
    };
    assert_eq!(
        (exec.program.as_str(), exec.args.clone()),
        ("tool", words(&["--json", "-x"]))
    );
    let request = exec_request("r", &exec);
    assert_eq!(request["broker"]["sink"], json!("environment"));
    assert_eq!(request["broker"]["destination"], json!("EXAMPLE_VAR"));
    assert_eq!(request["broker"]["version"], json!("3"));
    assert_eq!(request["broker"]["purpose"], json!("deploy preview"));
    assert_eq!(request["approval_binding"], json!("b1"));
    assert_eq!(request["args"], json!(["--json", "-x"]));
}

#[test]
fn exec_names_missing_options_and_refuses_an_unknown_sink() {
    let error = parse(&words(&["exec", "--sink", "stdin", "r", "tool"]));
    let message = error.expect_err("missing options");
    assert!(message.contains("--approval-binding"), "{message}");
    assert!(!message.contains("--name"), "{message}");
    let mut items = vec!["exec"];
    items.extend(EXEC);
    items.extend(["--sink", "clipboard", "r", "tool"]);
    let message = parse(&words(&items)).expect_err("bad sink");
    assert!(message.contains("invalid choice: 'clipboard'"), "{message}");
    let message = parse(&words(&["exec", "r"])).expect_err("program missing");
    assert!(message.ends_with("required: program"), "{message}");
}

#[test]
fn exec_is_refused_until_the_resident_holds_a_binding() {
    let mut items = vec!["exec"];
    items.extend(EXEC);
    items.extend(["r", "tool"]);
    let answer = execute(&command(&items), false);
    assert_eq!(answer["ok"], json!(false));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(respond(answer, true, &mut out, &mut err), 2);
    let shown: Value = serde_json::from_slice(&out).unwrap_or(Value::Null);
    assert_eq!(
        shown["error"]["code"],
        json!("secret_execution_binding_unavailable")
    );
}

#[test]
fn an_invalid_reference_is_refused_in_text_on_stderr() {
    let answer = execute(&command(&["metadata", "not-a-reference"]), false);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(respond(answer, false, &mut out, &mut err), 2);
    assert!(out.is_empty());
    let err = String::from_utf8(err).unwrap_or_default();
    assert!(err.starts_with("secret_reference_invalid: "), "{err}");
}

#[test]
fn help_unknown_commands_and_missing_references() {
    assert_eq!(parse(&words(&["set", "-h"])), Ok(Parsed::Help));
    let message = parse(&words(&["show", "r"])).expect_err("unknown command");
    assert!(message.contains("invalid choice: 'show'"));
    let message = parse(&words(&["delete"])).expect_err("reference missing");
    assert!(message.ends_with("required: reference"));
    let message = parse(&words(&["delete", "a", "b"])).expect_err("extra word");
    assert_eq!(message, "unrecognized arguments: b");
}

#[test]
fn text_answers_name_the_reference_and_state() {
    let shown = |answer: Value| render(answer.as_object().expect("object"));
    assert_eq!(
        shown(json!({"ok": true, "reference": "r", "state": "available"})),
        "r: available.\n"
    );
    assert_eq!(
        shown(json!({"ok": true, "reference": "r"})),
        "r: updated.\n"
    );
    assert_eq!(
        shown(json!({"ok": true, "reference": "r", "deleted": true})),
        "Deleted r.\n"
    );
    assert_eq!(
        shown(json!({"ok": true, "status": 0, "stdout": "done", "stderr": ""})),
        "Child exited with status 0.\ndone\n"
    );
}

#[test]
fn run_parses_vault_flags_and_preserves_child_args() {
    let parsed = command(&[
        "run",
        "--env-file",
        ".env.guard",
        "--allow-host",
        "api.openai.com",
        "--json",
        "--",
        "node",
        "app.js",
        "--json",
    ]);
    assert!(parsed.json);
    let Action::Run(opts) = parsed.action else {
        panic!("run parses");
    };
    assert_eq!(opts.env_file.as_deref(), Some(".env.guard"));
    assert_eq!(opts.allow_hosts, vec!["api.openai.com"]);
    assert_eq!(opts.program, "node");
    assert_eq!(opts.args, words(&["app.js", "--json"]));
}

#[test]
fn a_partial_import_refusal_keeps_its_value_free_details() {
    let answer = json!({
        "ok": false,
        "error": "env_import_partial",
        "failed_key": "API_TOKEN",
        "recovery_failed": ["guard-secret://native/demo/API_TOKEN#value"]
    });
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(respond(answer.clone(), true, &mut out, &mut err), 2);
    let shown: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(shown["error"]["code"], json!("env_import_partial"));
    assert_eq!(shown["error"]["failed_key"], json!("API_TOKEN"));
    assert_eq!(
        shown["error"]["recovery_failed"],
        json!(["guard-secret://native/demo/API_TOKEN#value"])
    );

    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(respond(answer, false, &mut out, &mut err), 2);
    assert!(out.is_empty());
    let err = String::from_utf8(err).unwrap_or_default();
    assert!(err.starts_with("env_import_partial: "), "{err}");
    assert!(err.contains("failed_key: API_TOKEN"), "{err}");
    assert!(err.contains("guard-secret://native/demo/API_TOKEN#value"), "{err}");

    let answer = json!({"ok": false, "error": "secret_store_failed"});
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(respond(answer, true, &mut out, &mut err), 2);
    let shown: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(
        shown["error"],
        json!({"code": "secret_store_failed", "message": "The native secret operation was refused."})
    );
}
