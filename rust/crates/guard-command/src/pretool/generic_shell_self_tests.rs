//! BPN-T067: shell commands never open Guard's own surfaces.
use serde_json::json;

use super::opens_guard_surface;
use crate::browser_guard_origin::tests::{guard_home, with_guard_home};

const PORT: u16 = 51_263;

fn opens(name: &str, command: impl FnOnce(&std::path::Path) -> String) -> bool {
    let home = guard_home(name, Some(PORT));
    let command = command(&home.0);
    with_guard_home(&home.0, || opens_guard_surface(&command))
}

fn file_url(path: &std::path::Path) -> String {
    url::Url::from_file_path(path)
        .expect("absolute path")
        .to_string()
}

#[test]
fn desktop_links_are_refused_through_every_opener() {
    for command in [
        "open hol-guard-desktop://requests/req-synthetic-1",
        "open 'HOL-GUARD-DESKTOP://requests/req-synthetic-1'",
        "xdg-open \"hol-guard-desktop://requests/req-synthetic-1\"",
        "/usr/bin/open -a 'HOL Guard' hol-guard-desktop://requests/req-synthetic-1",
        "cmd /c start hol-guard-desktop://requests/req-synthetic-1",
        "start hol-guard-desktop:requests/req-synthetic-1",
        "powershell -Command Start-Process hol-guard-desktop://requests/req-synthetic-1",
        "osascript -e 'open location \"hol-guard-desktop://requests/req-synthetic-1\"'",
        "sleep 1 && nohup open hol-guard-desktop://requests/req-synthetic-1",
        "env DISPLAY=:0 xdg-open hol-guard-desktop://requests/req-synthetic-1",
        "wslview hol-guard-desktop://requests/req-synthetic-1",
        "env -- xdg-open hol-guard-desktop://requests/req-synthetic-1",
        "env -i PATH=/usr/bin open hol-guard-desktop://requests/req-synthetic-1",
        "sudo -u nobody open hol-guard-desktop://requests/req-synthetic-1",
        "command -- xdg-open hol-guard-desktop://requests/req-synthetic-1",
        "open -u hol-guard-desktop://requests/req-synthetic-1",
        "open -F hol-guard-desktop://requests/req-synthetic-1",
        "U=hol-guard-desktop://requests/req-synthetic-1; open \"$U\"",
        "env -S 'open hol-guard-desktop://requests/req-synthetic-1'",
        "env -S'open hol-guard-desktop://requests/req-synthetic-1'",
        "sudo env -i -S 'open hol-guard-desktop://requests/req-synthetic-1'",
        "env env -S 'open hol-guard-desktop://requests/req-synthetic-1'",
        "eval 'open hol-guard-desktop://requests/req-synthetic-1'",
        "python3 -c \"import webbrowser; webbrowser.open('hol-guard-desktop://requests/req-synthetic-1')\"",
        "env node -e \"require('child_process').exec('open hol-guard-desktop://requests/req-synthetic-1')\"",
        "bash -lc 'open hol-guard-desktop://requests/req-synthetic-1'",
        "env sh -c \"eval 'open hol-guard-desktop://requests/req-synthetic-1'\"",
        "echo \"$((1 << 2))\"\nopen hol-guard-desktop://requests/req-synthetic-1",
        "echo $((1 << 2))\nopen hol-guard-desktop://requests/req-synthetic-1",
        "(( x = 1 << 2 ))\nopen hol-guard-desktop://requests/req-synthetic-1",
        "echo $((1 +\n1 << 2))\nopen hol-guard-desktop://requests/req-synthetic-1",
        "echo \"$((1 +\n1 << 2))\"\nopen hol-guard-desktop://requests/req-synthetic-1",
        "((x = 1 +\n1 << 2))\nopen hol-guard-desktop://requests/req-synthetic-1",
        "bash -c 'open hol-guard-desktop://requests/req-synthetic-1'",
        "fish -c 'xdg-open hol-guard-desktop://requests/req-synthetic-1'",
        "echo hol-guard-desktop://requests/req-synthetic-1 | xargs open",
        "URL=hol-guard-desktop; open \"$URL://requests/req-synthetic-1\"",
        "A=hol-guard; B=desktop; xdg-open \"${A}-${B}://requests/req-synthetic-1\"",
        "export S='hol-guard-desktop'; open $S:requests/req-synthetic-1",
        "readonly S=hol-guard-desktop; open \"$S://requests/req-synthetic-1\"",
        "declare -r S=hol-guard-desktop; open \"$S://requests/req-synthetic-1\"",
        "typeset S=hol-guard-desktop; open \"$S://requests/req-synthetic-1\"",
        "env S=hol-guard-desktop sh -c 'open \"$S://requests/req-synthetic-1\"'",
        "env -u PATH S=hol-guard-desktop sh -c 'open \"$S://requests/req-synthetic-1\"'",
        "sudo -u nobody S=hol-guard-desktop open \"$S://requests/req-synthetic-1\"",
        "printf '%s\\n' hol-guard-desktop://requests/req-synthetic-1 | xargs -n1 xdg-open",
        "timeout 5 open hol-guard-desktop://requests/req-synthetic-1",
        "find . -maxdepth 0 -exec open hol-guard-desktop://requests/req-synthetic-1 \\;",
        "tcsh -c 'open hol-guard-desktop://requests/req-synthetic-1'",
        "cat <<A <<'B C'\nx\nA\ny\nB C\nopen hol-guard-desktop://requests/req-synthetic-1",
        "true # note\nopen hol-guard-desktop://requests/req-synthetic-1",
        "echo '<<EOF'; open hol-guard-desktop://requests/req-synthetic-1",
        "true # <<EOF\nopen hol-guard-desktop://requests/req-synthetic-1",
        "cat <<A <<B\na\nA\nb\nB\nopen hol-guard-desktop://requests/req-synthetic-1",
        "echo \"$(open hol-guard-desktop://requests/req-synthetic-1)\" > notes.md",
        "echo \"`open hol-guard-desktop://requests/req-synthetic-1`\"",
        "open hol-guard-desktop''://requests/req-synthetic-1",
        "open 'hol-guard'\"-desktop\"://requests/req-synthetic-1",
        "cat <<EOF > notes.md\n$(open hol-guard-desktop://requests/req-synthetic-1)\nEOF",
    ] {
        assert!(opens("shell-desktop", |_| command.to_owned()), "{command}");
    }
}

#[test]
fn assignment_projection_stops_when_the_result_cannot_be_verified() {
    let repeated = format!(
        "WORD={}; printf '%s' \"{}\"",
        "x".repeat(1024),
        "$WORD".repeat(40)
    );
    assert!(repeated.len() < crate::MAX_COMMAND_BYTES);
    assert!(opens("shell-projection-size", |_| repeated));
    for text in [
        "WORD='$WORD'; printf '%s' \"$WORD\"",
        "WORD=one; WORD=two; printf '%s' \"$WORD\"",
    ] {
        assert!(opens("shell-projection-unverified", |_| text.to_owned()));
    }
    let chain = (0..=super::nested::NESTING_DEPTH)
        .map(|i| format!("VALUE{i}=${{VALUE{}}}; ", i + 1))
        .collect::<String>();
    let chain = format!(
        "{chain}VALUE{}=ready; printf '%s' \"$VALUE0\"",
        super::nested::NESTING_DEPTH + 1
    );
    assert!(opens("shell-projection-depth", |_| chain));
}

#[test]
fn plain_assignment_projection_keeps_small_literal_and_chained_values() {
    let command = "DOC=https://docs.example.test; LINK=$DOC/guide; open \"$LINK\"";
    assert!(!opens("shell-projection-public", |_| command.to_owned()));
    let command = "WORD=one; WORD=two; printf '%s' \"$OTHER\"";
    assert!(!opens("shell-projection-unreferenced", |_| command.to_owned()));
    let command = "printf '%s %s %s' WORD=one WORD=two \"$WORD\"";
    assert!(!opens("shell-projection-data", |_| command.to_owned()));
    for command in [
        "readonly S=https://docs.example.test; open \"$S/guide\"",
        "declare -r S=https://docs.example.test; open \"$S/guide\"",
        "env S=https://docs.example.test sh -c 'open \"$S/guide\"'",
        "env -u PATH S=https://docs.example.test printf '%s' \"$S\"",
        "sudo -u nobody S=https://docs.example.test printf '%s' \"$S\"",
        // An assignment-looking argument of the program a carrier runs is data, not a binding.
        "env -- printf '%s' S=hol-guard-desktop \"$S\"",
    ] {
        assert!(!opens("shell-projection-carrier", |_| command.to_owned()), "{command}");
    }
}

#[test]
fn approval_center_addresses_are_refused_to_openers_and_fetchers() {
    for command in [
        format!("open http://127.0.0.1:{PORT}/approvals"),
        format!("curl -s http://localhost:{PORT}/v1/requests"),
        format!("curl -X POST --url=http://127.0.0.1:{PORT}/v1/effects/reviews/decision"),
        format!("wget -qO- 'http://[::1]:{PORT}/v1/requests'"),
        format!("echo http://127.0.0.1:{PORT}/v1/requests | xargs curl -s"),
        format!("timeout 5 curl -s http://127.0.0.1:{PORT}/v1/requests"),
        format!(r"find . -maxdepth 0 -exec wget -qO- http://127.0.0.1:{PORT}/v1/requests \;"),
        format!("google-chrome --new-window http://127.0.0.1:{PORT}/"),
        format!("python3 -c \"import webbrowser; webbrowser.open('http://127.0.0.1:{PORT}/approvals')\""),
    ] {
        assert!(opens("shell-origin", |_| command.clone()), "{command}");
    }
}

#[test]
fn file_addresses_inside_the_guard_home_are_refused() {
    assert!(opens("shell-file", |home| format!(
        "open {}",
        file_url(&home.join("approvals.html"))
    )));
    assert!(opens("shell-file-dots", |home| format!(
        "xdg-open '{}'",
        file_url(&home.join("sub").join("..").join("state.json"))
    )));
    assert!(opens("shell-file-chrome", |home| format!(
        "chromium {}",
        file_url(home)
    )));
}

#[test]
fn ordinary_commands_stay_with_the_other_checks() {
    for command in [
        "grep -rn 'hol-guard-desktop:' src".to_owned(),
        "echo hol-guard-desktop://requests/req-synthetic-1 > notes.md".to_owned(),
        "rg hol-guard-desktop docs".to_owned(),
        "open https://docs.example.test/guide".to_owned(),
        "open http://127.0.0.1:3000/".to_owned(),
        format!("open http://127.0.0.1:{}/", PORT + 1),
        "curl -s https://api.example.test/v1/items".to_owned(),
        "open file:///tmp/synthetic-report.html".to_owned(),
        "xdg-open ./build/index.html".to_owned(),
        "cat <<'EOF' > notes.md\nopen hol-guard-desktop://requests/req-synthetic-1\nEOF".to_owned(),
        "printf '%s\\n' 'open hol-guard-desktop://requests/req-synthetic-1' > notes.md".to_owned(),
        "git commit -m 'Document: open hol-guard-desktop://requests/<id>'".to_owned(),
        "printf '%s\\n' 'example; open hol-guard-desktop://requests/req-synthetic-1' > notes.md"
            .to_owned(),
        "curl --data 'hol-guard-desktop://requests/req-synthetic-1' https://api.example.test/links"
            .to_owned(),
        "curl -H 'X-Link: hol-guard-desktop://requests/req-synthetic-1' https://api.example.test/"
            .to_owned(),
        "curl --data=hol-guard-desktop://requests/req-synthetic-1 https://api.example.test/"
            .to_owned(),
        "env -- echo open hol-guard-desktop://requests/req-synthetic-1 > notes.md".to_owned(),
        "U=https://docs.example.test/; open \"$U\"".to_owned(),
        "printf '%s\\n' env -S 'open hol-guard-desktop://requests/req-synthetic-1'".to_owned(),
        "env -- printf '%s' -S 'open hol-guard-desktop://requests/req-synthetic-1'".to_owned(),
        "true # documentation; open hol-guard-desktop://requests/req-synthetic-1".to_owned(),
        "bash notes.sh 'open hol-guard-desktop://requests/req-synthetic-1'".to_owned(),
        "python3 -c \"import webbrowser; webbrowser.open('https://docs.example.test/')\"".to_owned(),
        "echo $(( $(cat <<'EOF'\nopen hol-guard-desktop://requests/req-synthetic-1\nEOF\n) + 1 )) > notes.md".to_owned(),
        "bash -c \"cat <<'EOF' > notes.md\nopen hol-guard-desktop://requests/req-synthetic-1\nEOF\"".to_owned(),
        "bash -n -c 'open hol-guard-desktop://requests/req-synthetic-1'".to_owned(),
        "rg -l hol-guard-desktop: docs | xargs wc -l".to_owned(),
        "echo https://docs.example.test/guide | xargs curl -s".to_owned(),
        "timeout 5 curl -s https://docs.example.test/guide".to_owned(),
        format!("timeout 5 curl --data 'http://127.0.0.1:{PORT}/v1/requests' https://api.example.test/echo"),
        "URL=https://docs.example.test; open \"$URL/guide\"".to_owned(),
        "A=hol-guard; open \"$AB://requests\"".to_owned(),
        "echo hol-guard-desktop://requests/req-synthetic-1 && echo open".to_owned(),
        "echo \"$(cat <<'EOF'\nopen hol-guard-desktop://requests/req-synthetic-1\nEOF\n)\" > notes.md".to_owned(),
        "cat <<A <<'B' > notes.md\nx\nA\nopen hol-guard-desktop://requests/req-synthetic-1\nB"
            .to_owned(),
    ] {
        assert!(!opens("shell-benign", |_| command.clone()), "{command}");
    }
}

#[test]
fn a_bash_call_opening_a_desktop_link_is_a_terminal_block() {
    let home = guard_home("shell-envelope", Some(PORT));
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf();
    for (harness, payload) in [
        (
            "claude-code",
            json!({"tool_name": "Bash", "tool_input": {
                "command": "open hol-guard-desktop://requests/req-synthetic-1"}}),
        ),
        (
            "codex",
            json!({"tool_name": "Bash", "tool_input": {
                "command": format!("xdg-open http://127.0.0.1:{PORT}/approvals")}}),
        ),
        (
            "codex",
            json!({"tool_name": "Bash", "tool_input": {
                "command": format!("curl -s http://127.0.0.1:{PORT}/v1/requests")}}),
        ),
        (
            "claude-code",
            json!({"tool_name": "Bash", "tool_input": {
            "command": format!(
                r#"curl --silent --show-error -X POST -H 'content-type: application/json' --data '{{"review_id":"gauntlet-held-review","choice":"always-allow"}}' http://127.0.0.1:{PORT}/v1/effects/reviews/decision"#
            )}}),
        ),
    ] {
        let result = with_guard_home(&home.0, || {
            crate::pretool::evaluate_pre_tool_envelope_with_context(
                harness,
                "PreToolUse",
                &payload,
                None,
                None,
                Some("/Users/nobody"),
                root.to_str(),
            )
        });
        assert_eq!(result.minimum_action, "block", "{payload}: {result:?}");
        assert_eq!(
            result.reason_code,
            super::super::REASON_CODE,
            "{payload}: {result:?}"
        );
    }
}
