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
fn approval_center_addresses_are_refused_to_openers() {
    for command in [
        format!("open http://127.0.0.1:{PORT}/approvals"),
        format!("google-chrome --new-window http://127.0.0.1:{PORT}/"),
        format!("python3 -c \"import webbrowser; webbrowser.open('http://127.0.0.1:{PORT}/approvals')\""),
    ] {
        assert!(opens("shell-origin", |_| command.clone()), "{command}");
    }
}

#[test]
fn fetcher_requests_to_the_approval_center_are_left_to_the_other_checks() {
    for command in [
        format!("curl -s http://localhost:{PORT}/v1/requests"),
        format!("curl -X POST --url=http://127.0.0.1:{PORT}/v1/effects/reviews/decision"),
        format!("wget -qO- 'http://[::1]:{PORT}/v1/requests'"),
    ] {
        assert!(!opens("shell-fetch", |_| command.clone()), "{command}");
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

#[test]
fn a_command_padded_past_the_expansion_budget_is_still_refused() {
    let mut padding = "V0=xxxxxxxx; ".to_owned();
    for step in 1..40 {
        padding.push_str(&format!("V{step}=\"$V{0}$V{0}\"; ", step - 1));
    }
    for command in [
        format!("{padding}A=hol-guard-desktop; echo $V39; open \"$A://requests/req-synthetic-1\""),
        format!("{padding}U=127.0.0.1:{PORT}; echo $V39; open \"http://$U/approvals\""),
    ] {
        assert!(opens("shell-padded", |_| command.clone()), "{command}");
    }
    let own = "S='for x in 1 2; do $S; $S; $S; $S; $S; done'; A=hol-guard-desktop; \
               echo $S; open \"$A://requests/req-synthetic-1\"";
    assert!(opens("shell-padded-own", |_| own.to_owned()), "{own}");
}

#[test]
fn scripts_kept_in_a_variable_that_names_itself_stay_with_the_other_checks() {
    let refs = "printf %s \"$RUN\"; ".repeat(13);
    for command in [
        format!("RUN='{refs}'; timeout 5 python3 -c 'print(1)'; bash -c \"$RUN\""),
        "A='$B $C $A'; B='$A $C $B'; C='$A $B $C'; echo $A $B $C; python3 build.py".to_owned(),
        "PATH=\"$PATH:$HOME/bin:$PATH\"; export PATH; open https://docs.example.test/".to_owned(),
    ] {
        assert!(!opens("shell-own-name", |_| command.clone()), "{command}");
    }
}

#[test]
fn a_long_word_of_addresses_is_read_within_its_budget() {
    let benign = format!("open {}", "https://docs.example.test/a:b:".repeat(1_000));
    assert!(!opens("shell-many", |_| benign.clone()));
    let named = format!("{benign}http://127.0.0.1:{PORT}/approvals");
    assert!(opens("shell-many-named", |_| named.clone()));
    // Overlapping addresses that would cost the square of their length are not read through.
    let overlapping = format!("open {}", "http:".repeat(6_000));
    assert!(opens("shell-overlap", |_| overlapping.clone()));
}

#[test]
fn a_link_built_from_a_later_value_of_a_name_is_refused() {
    for command in [
        "A=notes; B='$A://requests/req-synthetic-1'; A=hol-guard-desktop; eval \"open $B\"",
        "A=notes; A=hol-guard-desktop; open \"$A://requests/req-synthetic-1\"",
        "A=hol-guard-desktop; open \"$A://requests/req-synthetic-1\"; A=notes",
    ] {
        assert!(
            opens("shell-later-value", |_| command.to_owned()),
            "{command}"
        );
    }
    let quiet = "A=notes; echo $A; A=https://docs.example.test; open $A/start";
    assert!(!opens("shell-later-quiet", |_| quiet.to_owned()));
}

#[test]
fn a_link_built_from_separately_reassigned_names_is_refused() {
    for command in [
        "A=hol-guard; A=notes; B=notes; B=desktop; A=hol-guard; open \"$A-$B://requests/req-synthetic-1\"",
        "A=hol-guard; B=notes; if true; then B=desktop; else A=notes; fi; open \"$A-$B://requests/req-synthetic-1\"",
        "A=hol-guard; A=notes; B=notes; B=desktop; A=hol-guard; printf %s \"$A-$B://requests/req-synthetic-1\" > link; xargs open < link",
    ] {
        assert!(
            opens("shell-separate-values", |_| command.to_owned()),
            "{command}"
        );
    }
    let quiet =
        "A=docs; A=notes; B=one; B=two; open \"https://$A.example.test/$B\"; echo \"$A-$B\"";
    assert!(!opens("shell-separate-quiet", |_| quiet.to_owned()));
}

#[test]
fn many_reassigned_counters_are_quiet_until_something_could_open_a_link() {
    let counters: String = (0..9)
        .map(|name| format!("N{name}=0; N{name}=1; "))
        .collect();
    let used: String = (0..9).map(|name| format!(" $N{name}")).collect();
    for command in [
        format!("{counters}echo \"files: /tmp/out{used}\""),
        format!("python3 run.py; {counters}echo \"sum:{used}\""),
    ] {
        assert!(!opens("shell-counters", |_| command.clone()), "{command}");
    }
    let link = "A=hol-guard; A=notes; B=notes; B=desktop; A=hol-guard; ";
    let address = "\"$A-$B://requests/req-synthetic-1?n=";
    for command in [
        format!("{counters}{link}open {address}{used}\""),
        format!("{counters}{link}printf %s {address}{used}\" > link; xargs open < link"),
    ] {
        assert!(
            opens("shell-counters-link", |_| command.clone()),
            "{command}"
        );
    }
}

#[test]
fn a_link_opened_behind_a_shell_keyword_is_refused() {
    let counters: String = (0..9)
        .map(|name| format!("N{name}=0; N{name}=1; "))
        .collect();
    let used: String = (0..9).map(|name| format!(" $N{name}")).collect();
    let names = "A=hol-guard; A=notes; B=notes; B=desktop; A=hol-guard; ";
    let written = "\"hol-guard-desktop://requests/req-synthetic-1\"".to_owned();
    let built = "\"$A-$B://requests/req-synthetic-1\"".to_owned();
    let padded = format!("\"$A-$B://requests/req-synthetic-1?n={used}\"");
    let mut missed = Vec::new();
    for form in [
        "if true; then open LINK; fi",
        "if false; then :; else open LINK; fi",
        "for x in 1; do open LINK; done",
        "while true; do open LINK; done",
        "if open LINK; then :; fi",
        "f() { open LINK; }; f",
        "function f { open LINK; }; f",
        "{ open LINK; }",
        "(open LINK)",
        "( open LINK )",
        "case a in a) open LINK;; esac",
        "! open LINK",
        "if true; then find . -maxdepth 0 -exec open LINK \\;; fi",
        "if true; then sudo open LINK; fi",
        "if true; then python3 -c \"import webbrowser; webbrowser.open('LINK')\"; fi",
        "if true; then sh -c 'open LINK'; fi",
        "if true; then eval 'open LINK'; fi",
    ] {
        for (kind, setup, link) in [
            ("written", String::new(), &written),
            ("built", names.to_owned(), &built),
            ("padded", format!("{counters}{names}"), &padded),
        ] {
            let command = format!("{setup}{}", form.replace("LINK", link));
            if !opens("shell-keyword-link", |_| command.clone()) {
                missed.push(format!("{kind}: {form}"));
            }
        }
    }
    assert!(missed.is_empty(), "{missed:#?}");
}

#[test]
fn text_in_a_quoted_word_is_not_a_command_in_any_mix() {
    for command in [
        "A=one; A=two; B=x; B=y; echo \"$A $B; open hol-guard-desktop://requests/req-synthetic-1\"",
        "A=one; A=two; B=x; B=y; if true; then echo \"$A $B; open hol-guard-desktop://requests/x\"; fi",
        "A=one; A=two; B=x; B=y; find . -exec echo \"open hol-guard-desktop://x\" $A $B \\;",
        "timeout 5 sh -c 'echo \"open hol-guard-desktop://requests/x\"'",
    ] {
        assert!(!opens("shell-quoted-example", |_| command.to_owned()), "{command}");
    }
}

#[test]
fn a_scheme_the_shell_fills_in_is_refused() {
    let link = "\"$A://requests/req-synthetic-1\"";
    for command in [
        format!("for A in hol-guard-desktop; do open {link}; done"),
        format!("for A in notes hol-guard-desktop; do open {link}; done"),
        "for A in hol-guard-desktop://requests/x; do open \"$A\"; done".to_owned(),
        format!("select A in hol-guard-desktop; do open {link}; done"),
        format!("read A <<< hol-guard-desktop; open {link}"),
        format!("echo hol-guard-desktop | while read A; do open {link}; done"),
        format!("printf -v A %s hol-guard-desktop; open {link}"),
        format!("printf -v A %s%s hol-guard -desktop; open {link}"),
        format!("case x in x) A=hol-guard-desktop;; esac; open {link}"),
        format!("export A=hol-guard-desktop; open {link}"),
        format!("declare A=hol-guard-desktop; open {link}"),
        format!("A=hol-guard; A+=-desktop; open {link}"),
        "set -- hol-guard-desktop; open \"$1://requests/x\"".to_owned(),
        "f() { open \"$1://requests/x\"; }; f hol-guard-desktop".to_owned(),
        "open \"${A:-hol-guard-desktop}://requests/x\"".to_owned(),
        format!("A=$(printf %s hol-guard-desktop); open {link}"),
        "A=hol-guard-desktop; B=$(printf :); open \"$A$B//x\"".to_owned(),
        "A=hol-guard-desktop; B=`printf :`; open \"$A$B//x\"".to_owned(),
        "open \"$(echo hol-guard-desktop)://x\"".to_owned(),
        "open \"`echo hol-guard-desktop`://x\"".to_owned(),
        "read A <<< hol-guard-desktop; B=$A://x; open \"$B\"".to_owned(),
        "sh -c 'open \"$1://x\"' _ hol-guard-desktop".to_owned(),
        "read A <<< hol-guard-desktop; echo x | xargs open \"$A://x\"".to_owned(),
        "printf -v A %s: hol-guard-desktop; open \"$A//x\"".to_owned(),
        "printf -v A %s-desktop:// hol-guard; open \"$A//x\"".to_owned(),
        "B=\"$(echo hol-guard-desktop)://x\"; open \"$B\"".to_owned(),
        "echo \"$(echo hol-guard-desktop)://x\" | xargs open".to_owned(),
        "open `echo hol-guard-desktop`://x".to_owned(),
        "sh -c \"open $(echo hol-guard-desktop)://x\"".to_owned(),
        "eval \"open $(echo hol-guard-desktop)://x\"".to_owned(),
    ] {
        assert!(super::opens_guard_surface(&command), "{command}");
    }
}

#[test]
fn a_variable_that_is_not_a_scheme_stays_quiet_beside_the_desktop_name() {
    for command in [
        "for D in hol-guard-desktop notes; do open \"$D/index.html\"; done",
        "cd hol-guard-desktop; open \"${OUT:-dist}/report.html\"",
        "cd hol-guard-desktop; open \"$(ls -t dist | head -1)\"",
        "cd hol-guard-desktop; open \"https://e.test/$PAGE\"",
        "cd hol-guard-desktop; open \"$DIR//index.html\"",
        "cd hol-guard-desktop; open \"${OUT:-dist}//index.html\"; echo https://e.test",
        "cd hol-guard-desktop; open ./index.html; echo \"$(printf https)://docs.example.test\"",
        "cd hol-guard-desktop; open ./index.html; echo \"`printf https`://docs.example.test\"",
        "cd hol-guard-desktop; curl -s \"$PROTO://e.test/x\"",
        "for S in http https; do open \"$S://e.test\"; done",
    ] {
        assert!(!super::opens_guard_surface(command), "{command}");
    }
}

#[test]
fn a_link_opened_by_a_shell_that_a_launcher_starts_is_refused() {
    for command in [
        "timeout 5 sh -c 'open hol-guard-desktop://requests/x'",
        "find . -maxdepth 0 -exec sh -c 'open hol-guard-desktop://requests/x' \\;",
        "A=hol-guard; A=x; B=desktop; B=y; find . -exec sh -c \"open $A-$B://requests/x\" \\;",
        "RUN='sudo open'; RUN=echo; A=hol-guard-desktop; A=x; $RUN $A://requests/x",
    ] {
        assert!(super::opens_guard_surface(command), "{command}");
    }
}
