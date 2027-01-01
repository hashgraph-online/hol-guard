//! Which read-only calls run in this process, and what each check holds.
use super::*;
use crate::contained_workspace_sink::runs;
use crate::contained_workspace_sink::tests::{handed, names_the_other_sink, names_the_runtime};
use std::path::Path;

const HOME: &str = r"C:\guard\home";

fn receipt(route: Route) -> Map<String, Value> {
    json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": route.0,
        "required_execution_profile": route.1,
    })
    .as_object()
    .unwrap()
    .clone()
}

fn call(command: &str) -> Map<String, Value> {
    json!({ "tool_name": "Bash", "tool_input": { "command": command } })
        .as_object()
        .unwrap()
        .clone()
}

/// A project with one script for each interpreter, each printing `read`.
fn project() -> (tempfile::TempDir, String) {
    let folder = tempfile::tempdir().unwrap();
    let workspace = windows_readonly::canonical(folder.path()).unwrap();
    std::fs::write(workspace.join("report.py"), "print('read')").unwrap();
    std::fs::write(workspace.join("report.js"), "console.log('read')").unwrap();
    let text = workspace.to_str().unwrap().to_owned();
    (folder, text)
}

/// The hook names the runtime for a script on its own, and Guard's other sink
/// for the same script with anything around it.
#[test]
fn a_read_only_script_is_handed_to_the_runtime() {
    let (_folder, workspace) = project();
    let workspace = Path::new(&workspace);
    for (expected, command) in [
        (ROUTES[0], "python3 report.py"),
        (ROUTES[1], "node report.js"),
    ] {
        let answer = Value::Object(receipt(expected));
        names_the_runtime(handed(workspace, answer.clone(), command));
        let filtered = format!("{command} | tail -5");
        names_the_other_sink(handed(workspace, answer, &filtered));
    }
}

#[test]
fn only_a_live_read_only_denial_names_a_route() {
    for expected in ROUTES {
        assert_eq!(route(&receipt(expected)), Some(expected));
        for (name, value) in [
            ("decision", json!("allow")),
            ("policy_action", json!("review")),
            (
                "reason_code",
                json!("native_workspace_containment_required"),
            ),
            (
                "required_execution_profile",
                json!("workspace-contained-v1"),
            ),
            ("observe_mode", json!(true)),
            ("observe_mode", json!("false")),
        ] {
            let mut other = receipt(expected);
            other.insert(name.to_owned(), value);
            assert_eq!(route(&other), None, "{name}");
        }
    }
    // A Python reason never opens the Node sandbox, nor the reverse.
    assert_eq!(route(&receipt((ROUTES[0].0, NODE_PROFILE))), None);
    assert_eq!(route(&receipt((ROUTES[1].0, PROFILE))), None);
}

/// Only a program on its own comes here. Everything in front of it, behind it
/// or around it is Guard's other sink's to settle.
#[test]
fn a_script_that_is_the_whole_command_comes_here() {
    let (_folder, workspace) = project();
    let answer = Value::Object(receipt(ROUTES[0]));
    let asked = |command: &str, extra: Value| {
        let mut input = json!({ "command": command }).as_object().unwrap().clone();
        input.extend(extra.as_object().unwrap().clone());
        runs(&answer, &input, &workspace, HOME)
    };
    for command in [
        "python3 report.py",
        "python3 report.py --month 3",
        "python3 -c 'print(1)'",
        "node report.js",
    ] {
        assert!(asked(command, json!({})), "{command}");
        assert!(!asked(command, json!({ "cwd": workspace })), "{command}");
    }
    for command in [
        "cd sub && python3 report.py",
        "timeout 5 python3 report.py",
        "timeout 0 python3 report.py",
        "nohup python3 report.py",
        "nice python3 report.py",
        "command python3 report.py",
        "MODE=fast python3 report.py",
        "python3 report.py > out.txt",
        "python3 report.py 2>&1",
        "python3 report.py | tail -5",
        "python3 report.py; python3 report.py",
        "python3 report.py\npython3 report.py",
        "python3 report.py &",
        "(python3 report.py)",
        "bash -c 'python3 report.py'",
        "npm test",
        "git status",
        "",
    ] {
        assert!(!asked(command, json!({})), "{command}");
    }
    let mut watched = receipt(ROUTES[0]);
    watched.insert("observe_mode".to_owned(), json!(true));
    let input = json!({ "command": "python3 report.py" });
    let input = input.as_object().unwrap();
    assert!(!runs(&Value::Object(watched), input, &workspace, HOME));
}

#[test]
fn only_a_plan_for_the_same_sandbox_is_launched() {
    let plan = |change: Value| {
        let mut plan = json!({
            "profile_version": PROFILE,
            "backend": windows_readonly::BACKEND,
            "workspace": r"C:\work",
            "cwd": r"C:\work",
            "command": [r"C:\Python\python.exe", "report.py"],
        });
        plan.as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        json!({ "value": plan })
    };
    let (resolved, arguments) = launch(&plan(json!({})), ROUTES[0], 60).unwrap();
    assert_eq!(resolved, [r"C:\Python\python.exe", "report.py"]);
    assert_eq!(
        arguments,
        [
            windows_readonly::COMMAND,
            "--workspace",
            r"C:\work",
            "--cwd",
            r"C:\work",
            "--timeout-seconds",
            "60",
            "--",
            r"C:\Python\python.exe",
            "report.py"
        ]
    );
    for other in [
        plan(json!({ "profile_version": NODE_PROFILE })),
        plan(json!({ "backend": "another" })),
        plan(json!({ "command": [] })),
        plan(json!({ "command": ["python.exe", 3] })),
        plan(json!({ "workspace": null })),
        json!({ "reason_code": "pytest_restricted_invalid_command", "message": "No." }),
        json!({}),
    ] {
        assert!(launch(&other, ROUTES[0], 60).is_none(), "{other}");
    }
}

/// Both questions after the plan must name the same sandbox again, and the
/// second is about the program the plan resolved.
#[test]
fn a_changed_answer_starts_nothing_and_the_same_one_runs() {
    let (_folder, workspace) = project();
    let search_path = crate::windows_box::search_path();
    let mut ran = 0;
    for (program, script, expected) in [
        ("python3", "report.py", ROUTES[0]),
        ("node", "report.js", ROUTES[1]),
    ] {
        let payload = call(&format!("{program} {script}"));
        let argv = direct(&format!("{program} {script}"), &workspace, HOME).unwrap();
        let ask = |answers: [Option<Map<String, Value>>; 2]| {
            let mut asked = Vec::new();
            let mut answers = answers.into_iter();
            let launch = authorized(
                &payload,
                &argv,
                &workspace,
                &search_path,
                expected,
                60,
                |call| {
                    asked.push(call["tool_input"]["command"].as_str().unwrap().to_owned());
                    answers.next().flatten()
                },
            );
            (launch, asked)
        };
        let same = || Some(receipt(expected));
        let (Some(launch), asked) = ask([same(), same()]) else {
            // This machine has no such interpreter the sandbox may start.
            continue;
        };
        assert_eq!(asked[0], format!("{program} {script}"));
        assert_eq!(asked.len(), 2);
        assert!(
            asked[1].contains(".exe") && asked[1].ends_with(script),
            "{asked:?}"
        );
        let changed = Some(receipt((
            "native_workspace_containment_required",
            expected.1,
        )));
        assert_eq!(ask([changed.clone(), same()]).0, None);
        assert_eq!(ask([same(), changed]).0, None);
        assert_eq!(ask([None, same()]).0, None);
        assert_eq!(ask([same(), None]).0, None);

        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let started = Cell::new(false);
        let code = windows_readonly::launch_to(
            &launch,
            &mut Shown::new(&mut stdout),
            &mut Shown::new(&mut stderr),
            &started,
        )
        .unwrap();
        let stderr = String::from_utf8_lossy(&stderr);
        assert_eq!((code, started.get()), (0, true), "{stderr}");
        assert_eq!(String::from_utf8_lossy(&stdout).trim(), "read");
        ran += 1;
    }
    assert!(ran > 0, "neither Python nor Node could be planned");
}
