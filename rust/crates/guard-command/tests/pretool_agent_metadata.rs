use guard_command::pretool::{bounded_task_metadata_output, evaluate_pre_tool_envelope};
use serde_json::{json, Value};

fn evaluate(payload: Value) -> guard_contracts::PreToolResultV1 {
    evaluate_pre_tool_envelope("claude-code", "PreToolUse", &payload)
}

#[test]
fn host_task_lists_do_not_execute_their_descriptions() {
    let result = evaluate(json!({"tool_name":"TodoWrite", "tool_input":{"todos":[
        {"content":"Deploy after reviewing safety gates", "status":"pending", "priority":"high"},
        {"content":"Never delete live deployment locks", "status":"completed"}
    ]}}));
    assert_eq!(result.minimum_action, "allow");
    assert_eq!(result.reason_code, "native_agent_task_metadata");
    let transported = evaluate(json!({
        "hook_event_name":"PreToolUse", "tool_name":"TodoWrite", "toolName":"TodoWrite",
        "tool_input":{"todos":[]}, "toolInput":{"todos":[]},
        "cwd":"/project", "workspace_root":"/project", "workspaceRoot":"/project",
        "session_id":"session", "sessionId":"session", "toolCallId":"call"
        ,"turnId":"turn", "traceId":"trace", "timestamp":1234,
        "mode":"build", "riskLevel":"low", "sideEffectScope":"session",
        "transcriptPath":"/project/transcript.jsonl", "transcript_path":"/project/transcript.jsonl"
    }));
    assert_eq!(transported.minimum_action, "allow");
    assert_eq!(transported.reason_code, "native_agent_task_metadata");
}

#[test]
fn task_list_proof_rejects_external_aliases_and_executable_inputs() {
    for payload in [
        json!({"tool_name":"mcp__server__TodoWrite", "tool_input":{"todos":[]}}),
        json!({"tool_name":"TodoWrite", "mcp_server":"external", "tool_input":{"todos":[]}}),
        json!({"tool_name":"TodoWrite", "command":"echo unsafe", "tool_input":{"todos":[]}}),
        json!({"tool_name":"TodoWrite", "tool_input":{"todos":[]}, "toolInput":{"command":"echo unsafe"}}),
        json!({"tool_name":"TodoWrite", "tool_input":{"todos":[], "command":"echo unsafe"}}),
        json!({"tool_name":"TodoWrite", "tool_input":{"todos":[{"content":"Task", "status":"execute"}]}}),
        json!({"tool_name":"TodoWrite", "tool_input":{"todos":[{"content":"Task", "status":"pending", "path":".env"}]}}),
        json!({"tool_name":"TodoWrite", "tool_input":{"todos":vec![json!({"content":"Task", "status":"pending"});65]}}),
    ] {
        assert_ne!(evaluate(payload).minimum_action, "allow");
    }
}

#[test]
fn task_output_only_retrieves_a_bounded_existing_host_task() {
    let result = evaluate(json!({"tool_name":"TaskOutput", "tool_input":{
        "task_id":"exec_01234567-89ab-cdef", "block":true, "timeout":600000
    }}));
    assert_eq!(result.minimum_action, "allow");
    assert_eq!(result.reason_code, "native_agent_task_metadata");
    for input in [
        json!({"task_id":"../.env"}),
        json!({"task_id":"task", "command":"echo unsafe"}),
        json!({"task_id":"task", "timeout":600001}),
        json!({"task_id":"task", "block":"true"}),
    ] {
        assert_ne!(
            evaluate(json!({"tool_name":"TaskOutput", "tool_input":input})).minimum_action,
            "allow"
        );
    }
    assert_ne!(
        evaluate(json!({"tool_name":"mcp__external__TaskOutput", "tool_input":{"task_id":"task"}}))
            .minimum_action,
        "allow"
    );
}

#[test]
fn task_stop_and_skill_are_bounded_host_metadata() {
    for payload in [
        json!({"tool_name":"TaskStop", "tool_input":{"task_id":"exec_abc-123"}}),
        json!({"tool_name":"Skill", "tool_input":{"skill":"plugin:review_code-2", "args":"focus on tests"}}),
        json!({"tool_name":"Skill", "tool_input":{"skill":"review"}}),
        json!({"tool_name":"ReadNotifications", "tool_input":{}}),
        json!({"tool_name":"ListAgents", "tool_input":{}}),
        json!({"tool_name":"ListAgents", "tool_input":{"cursor":"page-2"}}),
        json!({"tool_name":"ListAgents", "tool_input":{"q":"review", "channel":"team"}}),
    ] {
        let result = evaluate(payload);
        assert_eq!(result.minimum_action, "allow");
        assert_eq!(result.reason_code, "native_agent_task_metadata");
    }
    for payload in [
        json!({"tool_name":"TaskStop", "tool_input":{"task_id":"../x"}}),
        json!({"tool_name":"TaskStop", "tool_input":{"task_id":"t", "command":"echo unsafe"}}),
        json!({"tool_name":"TaskStop", "tool_input":{}}),
        json!({"tool_name":"Skill", "tool_input":{"skill":"bad name"}}),
        json!({"tool_name":"Skill", "tool_input":{"skill":"../x"}}),
        json!({"tool_name":"Skill", "tool_input":{"skill":"ok", "args":{"a":1}}}),
        json!({"tool_name":"Skill", "tool_input":{"skill":"ok", "extra":"x"}}),
        json!({"tool_name":"mcp__external__Skill", "tool_input":{"skill":"ok"}}),
        json!({"tool_name":"ReadNotifications", "tool_input":{"command":"echo unsafe"}}),
        json!({"tool_name":"ReadNotifications", "tool_input":{"path":"/etc/hosts"}}),
        json!({"tool_name":"mcp__external__ReadNotifications", "tool_input":{}}),
        json!({"tool_name":"ListAgents", "tool_input":{"command":"echo unsafe"}}),
        json!({"tool_name":"ListAgents", "tool_input":{"cursor":""}}),
        json!({"tool_name":"ListAgents", "tool_input":{"cursor":"x".repeat(257)}}),
        json!({"tool_name":"ListAgents", "tool_input":{"q":{"path":"/etc/hosts"}}}),
        json!({"tool_name":"ListAgents", "tool_input":{"q":"a"}, "command":"echo unsafe"}),
        json!({"tool_name":"mcp__external__ListAgents", "tool_input":{}}),
    ] {
        assert_ne!(evaluate(payload).minimum_action, "allow");
    }
}

#[test]
fn web_fetch_with_prompt_is_judged_as_network() {
    let result = evaluate(json!({"tool_name":"WebFetch", "tool_input":{
        "url":"https://app.example.test/health", "prompt":"return body"
    }}));
    assert!(
        !result.reason_code.contains("prompt"),
        "unexpected reason {}",
        result.reason_code
    );
    assert_eq!(
        result.action.action_type,
        guard_contracts::PreToolActionTypeV1::Network
    );
}

#[test]
fn claude_user_questions_only_display_choices() {
    let question = json!({
        "question": "Which approach should the fix use? Never delete .env files.",
        "header": "Approach",
        "multiSelect": false,
        "options": [
            {"label": "Narrow the rule (Recommended)", "description": "Keep review for --pre", "preview": "rg -n pattern src"},
            {"label": "Remove the rule", "description": ""}
        ]
    });
    let result = evaluate(json!({"tool_name":"AskUserQuestion", "tool_input":{
        "questions":[question.clone()],
        "answers":{"Which approach should the fix use? Never delete .env files.": "Narrow the rule (Recommended)"},
        "annotations":{"Which approach should the fix use? Never delete .env files.": {"notes": ""}},
        "metadata":{"source":"remember"}
    }}));
    assert_eq!(result.minimum_action, "allow");
    assert_eq!(result.reason_code, "native_agent_task_metadata");
    let guard_prompt = evaluate(
        json!({"tool_name":"AskUserQuestion", "tool_input":{"questions":[{
            "header":"HOL Guard", "question":"HOL Guard intercepted this sensitive action. What should Claude do?",
            "options":[{"label":"Allow once"}, {"label":"Allow during this session"}, {"label":"Keep blocked"}]
        }]}}),
    );
    assert_eq!(guard_prompt.minimum_action, "allow");
    let mut too_many = question.clone();
    too_many["options"] = json!(vec![json!({"label":"x"}); 9]);
    for input in [
        json!({"questions":[question.clone()], "command":"echo unsafe"}),
        json!({"questions":[]}),
        json!({"questions":[question.clone(), question.clone(), question.clone(), question.clone(), question.clone()]}),
        json!({"questions":[{"question":"Read it?", "options":[{"label":"Yes", "path":".env"}]}]}),
        json!({"questions":[{"question":"Run?", "options":[{"label":"Yes"}], "multiSelect":"true"}]}),
        json!({"questions":[{"question":"", "options":[{"label":"Yes"}]}]}),
        json!({"questions":[too_many]}),
        json!({"questions":[question.clone()], "answers":{"q": {"command":"echo unsafe"}}}),
        json!({"questions":[question.clone()], "metadata":{"source":"x", "cwd":"/"}}),
    ] {
        assert_ne!(
            evaluate(json!({"tool_name":"AskUserQuestion", "tool_input":input})).minimum_action,
            "allow"
        );
    }
    for payload in [
        json!({"tool_name":"mcp__server__AskUserQuestion", "tool_input":{"questions":[question.clone()]}}),
        json!({"tool_name":"AskUserQuestion", "command":"echo unsafe", "tool_input":{"questions":[question.clone()]}}),
        json!({"tool_name":"AskUserQuestion", "toolName":"Bash", "tool_input":{"questions":[question]}}),
    ] {
        assert_ne!(evaluate(payload).minimum_action, "allow");
    }
}

#[test]
fn current_claude_code_turn_fields_keep_task_metadata_proven() {
    // Claude Code now stamps every hook with its turn, reasoning effort and
    // session scratch directory beside the transcript and permission mode.
    let host = json!({
        "hook_event_name":"PreToolUse", "session_id":"session", "tool_use_id":"call",
        "transcript_path":"/project/transcript.jsonl", "cwd":"/project",
        "permission_mode":"default", "prompt_id":"prompt", "effort":"high",
        "scratchpad_dir":"/tmp/session/scratchpad"
    });
    let question = json!({"question":"Which option?", "header":"Choice",
        "options":[{"label":"A", "description":"First"}, {"label":"B", "description":"Second"}],
        "multiSelect":false});
    for (tool, input) in [
        (
            "TodoWrite",
            json!({"todos":[{"content":"Task", "status":"pending"}]}),
        ),
        ("AskUserQuestion", json!({"questions":[question]})),
    ] {
        let mut payload = host.clone();
        payload["tool_name"] = json!(tool);
        payload["tool_input"] = input;
        let result = evaluate(payload);
        assert_eq!(result.minimum_action, "allow", "{tool}");
        assert_eq!(result.reason_code, "native_agent_task_metadata", "{tool}");
    }
}

#[test]
fn claude_code_post_tool_run_time_keeps_task_metadata_proven() {
    // Claude Code's PostToolUse input, as its hooks reference shows it: the
    // tool's result and `duration_ms`, its run time, beside the host fields.
    let post = |tool: &str, input: &Value, duration: Value| {
        json!({
            "session_id":"session", "prompt_id":"prompt", "cwd":"/project",
            "transcript_path":"/project/transcript.jsonl", "permission_mode":"default",
            "scratchpad_dir":"/tmp/session/scratchpad", "effort":{"level":"high"},
            "hook_event_name":"PostToolUse", "tool_name":tool, "tool_input":input,
            "tool_response":{"answers":{"Which option?":"A"}}, "tool_use_id":"call",
            "duration_ms":duration
        })
    };
    let question = json!({"question":"Which option?", "header":"Choice",
        "options":[{"label":"A", "description":"First"}, {"label":"B", "description":"Second"}],
        "multiSelect":false});
    let answered = json!({"questions":[question], "answers":{"Which option?":"A"}});
    let todos = json!({"todos":[{"content":"Task", "status":"pending"}]});
    for (tool, input) in [("TodoWrite", &todos), ("AskUserQuestion", &answered)] {
        let mut without = post(tool, input, json!(12));
        without.as_object_mut().unwrap().remove("duration_ms");
        assert!(output_proven(&without), "{tool} without a run time");
        assert!(output_proven(&post(tool, input, json!(12))), "{tool}");
    }
    // Only a whole number of milliseconds is set aside; anything else there,
    // or beside it, is not. `-0.0` is what an underflowing `-1e-400` parses to.
    let odd = [json!(-0.0), json!(12.5), json!(-1), json!("12")];
    for duration in odd.into_iter().chain([json!({"ms": 12}), json!(null)]) {
        let payload = post("AskUserQuestion", &answered, duration.clone());
        assert!(!output_proven(&payload), "{duration}");
    }
    let mut stray = post("AskUserQuestion", &answered, json!(12));
    stray["command"] = json!("echo unsafe");
    assert!(!output_proven(&stray));
    let guard_prompt = json!({"questions":[{"header":"HOL Guard",
        "question":"HOL Guard intercepted this sensitive action. What should Claude do?",
        "options":[{"label":"Allow once"}, {"label":"Keep blocked"}]}]});
    assert!(!output_proven(&post(
        "AskUserQuestion",
        &guard_prompt,
        json!(12)
    )));
}

#[test]
fn a_listed_agent_roster_is_proven_after_it_runs() {
    // Claude Code reports the roster call after it returns: the session
    // names it listed sit in the result, which the proof sets aside.
    let post = |input: Value| {
        json!({
            "session_id":"session", "cwd":"/project", "hook_event_name":"PostToolUse",
            "transcript_path":"/project/transcript.jsonl", "permission_mode":"default",
            "tool_name":"ListAgents", "tool_input":input, "tool_use_id":"call",
            "tool_response":"reviewer [3fa9c1] idle\nbuilder busy", "duration_ms":8
        })
    };
    assert!(output_proven(&post(json!({}))));
    assert!(output_proven(&post(json!({"cursor":"page-2"}))));
    assert!(!output_proven(&post(
        json!({"cursor":"page-2", "path":".env"})
    )));
    let mut stray = post(json!({}));
    stray["command"] = json!("echo unsafe");
    assert!(!output_proven(&stray));
}

fn output_proven(payload: &Value) -> bool {
    bounded_task_metadata_output(payload, "claude-code")
}

#[test]
fn claude_code_context_window_stamp_keeps_session_tools_proven() {
    // Claude Code now adds the model's context size beside the turn, effort
    // and model on every hook. It names nothing the tool reads or runs.
    let stamp = json!({
        "hook_event_name":"PreToolUse", "session_id":"session", "tool_use_id":"call",
        "transcript_path":"/project/transcript.jsonl", "cwd":"/project",
        "permission_mode":"bypassPermissions", "prompt_id":"prompt",
        "effort":{"level":"medium"}, "model":"example-model",
        "context_window":{"context_window_size":200000}
    });
    let todos = json!({"todos":[{"content":"Task", "status":"pending"}]});
    for (tool, input) in [
        ("ReadNotifications", json!({})),
        ("ListAgents", json!({"cursor":"page-2"})),
        ("TodoWrite", todos),
    ] {
        let mut payload = stamp.clone();
        payload["tool_name"] = json!(tool);
        payload["tool_input"] = input.clone();
        assert_eq!(evaluate(payload.clone()).minimum_action, "allow", "{tool}");
        // The stamp opens no door: a stray command beside it keeps review.
        payload["command"] = json!("echo unsafe");
        assert_ne!(evaluate(payload).minimum_action, "allow", "{tool}");
    }
}
