//! Which calls may keep a home library folder: the folder a call names, a
//! copied input, and a call bridged from inside a program.

use crate::pretool_git_library_path_session::{assert_stopped, calls, Fixture, CLIMBS};
use serde_json::{json, Value};
use std::path::Path;

const READ: &str = "git log --oneline -3";

/// An Oh My Pi `bash` call for `command`, with a copy of its input in each of
/// `containers`, and the given folder in it when there is one.
fn bash_call(command: &str, session: &Path, containers: &[(&str, Option<Value>)]) -> Value {
    let mut payload = json!({"tool_name": "bash", "cwd": session.to_str(),
        "tool_input": {"command": command}});
    for (container, folder) in containers {
        payload[*container]["command"] = json!(command);
        if let Some(folder) = folder {
            payload[*container]["cwd"] = folder.clone();
        }
    }
    payload
}

#[test]
fn a_call_that_names_home_as_its_folder_keeps_the_stop_in_every_container() {
    for entry_on in [false, true] {
        let mut fixture = Fixture::new(&format!("container-{entry_on}"));
        fixture.entry_on = entry_on;
        let library = fixture.at("home/.local/lib");
        let project = fixture.at("home/project");
        let home = || Some(json!(fixture.at("home")));
        for containers in [
            &[("tool_input", home())][..],
            &[("toolInput", home())],
            &[("arguments", home())],
            &[("toolInput", home()), ("arguments", home())],
            &[("tool_input", home()), ("toolInput", home())],
            &[("tool_input", Some(json!(project))), ("arguments", home())],
            &[("arguments", Some(json!(7)))],
        ] {
            let call = bash_call(READ, &project, containers);
            let result = fixture.judge("omp", &call, &project, Some(&library));
            assert_stopped(&result, &format!("{containers:?}"));
        }
        // The climb is stopped for every harness that carries such a folder.
        for (harness, command) in calls(&CLIMBS) {
            for container in ["tool_input", "toolInput", "arguments", "params"] {
                for value in [json!(project), json!(""), Value::Null] {
                    let mut call = bash_call(command, &project, &[(container, Some(value))]);
                    if harness != "omp" {
                        call["tool_name"] = json!("Bash");
                    }
                    let result = fixture.judge(harness, &call, &project, Some(&library));
                    assert_stopped(&result, &format!("{harness}: {command}: {container}"));
                }
            }
        }
    }
}

#[test]
fn a_copied_input_without_a_folder_stays_quiet() {
    for entry_on in [false, true] {
        let mut fixture = Fixture::new(&format!("copied-{entry_on}"));
        fixture.entry_on = entry_on;
        let library = fixture.at("home/.local/lib");
        let project = fixture.at("home/project");
        for containers in [
            &[("toolInput", None)][..],
            &[("arguments", None)],
            &[("toolInput", None), ("arguments", None)],
        ] {
            let call = bash_call(CLIMBS[0], &project, containers);
            let result = fixture.judge("omp", &call, &project, Some(&library));
            assert_eq!(result.minimum_action, "allow", "{containers:?}");
        }
    }
}

#[test]
fn a_bridged_call_keeps_the_stop() {
    let fixture = Fixture::new("bridged");
    let library = fixture.at("home/.local/lib");
    let project = fixture.at("home/project");
    let eval = |arguments: String| {
        let code = format!("const r = await tool.bash({{{arguments}}}); display(r);");
        json!({"tool_name": "eval", "cwd": project.to_str(),
            "tool_input": {"language": "js", "code": code}})
    };
    let named = eval(format!(
        "command: {}, cwd: {}",
        json!(READ),
        json!(fixture.at("home"))
    ));
    let result = fixture.judge("omp", &named, &project, Some(&library));
    assert_stopped(&result, "a bridged call that names home");
    // The program around a bridged call can do more than the call shows, so
    // the climb keeps its stop there too.
    let climb = eval(format!("command: {}", json!(CLIMBS[0])));
    let result = fixture.judge("omp", &climb, &project, Some(&library));
    assert_stopped(&result, "a bridged climb");
}
