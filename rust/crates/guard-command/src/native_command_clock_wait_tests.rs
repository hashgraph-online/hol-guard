use super::*;

/// Waits that read the clock and compare it as a string or a number. `[`
/// spells the string comparison `\>`, and `[[` spells it as a bare `>`; both
/// read the clock and open nothing.
#[test]
fn clock_waits_are_allowed() {
    let binding = binding_with_layers(serde_json::json!([]));
    for command in [
        r#"until [ "$(date +%H%M%S)" \> "145135" ]; do sleep 5; done; echo quiet-window-done"#,
        r#"while true; do t=$(date +%H%M%S); if [ "$t" \> "145135" ]; then echo done; break; fi; sleep 10; done"#,
        r#"until [ "$(date +%Y%m%d)" \> "20200101" ]; do sleep 5; done; echo quiet-window-done"#,
        r#"while true; do t=$(date +%Y%m%d); if [ "$t" \> "20200101" ]; then echo done; break; fi; sleep 10; done"#,
        r#"while [ "$(date +%H%M)" \< "1500" ]; do sleep 30; done; echo ok"#,
        r#"[ "$(date +%H)" \> "12" ] && echo late"#,
        r#"until [ "$(date +%s)" -ge 1796112000 ]; do sleep 5; done; echo ok"#,
        r#"while :; do t=$(date +%s); if [ "$t" -ge 1600000000 ]; then echo done; break; fi; sleep 5; done"#,
        r#"while true; do t=$(date +%s); if [ "$t" -ge 1600000000 ]; then break; fi; sleep 5; done; echo ready"#,
        r#"while [[ "$(date +%H%M%S)" < "145135" ]]; do sleep 5; done; echo ok"#,
        r#"until [[ "$(date +%H%M%S)" > "145135" ]]; do sleep 5; done; echo quiet-window-done"#,
        r#"while true; do t=$(date +%H%M%S); if [[ "$t" > "145135" ]]; then echo done; break; fi; sleep 10; done"#,
        r#"if [[ "$(date +%H%M)" > "1500" ]]; then echo late; fi"#,
        r#"[[ "a" < "b" ]] && echo yes"#,
        r#"[[ "a" < "b" ]]"#,
        r#"while [ "$(date +%H%M)" \< "0000" ]; do sleep 30; done; echo ok"#,
        r#"[ "$(date +%H)" \> "12" ] && echo late || echo early"#,
        r#"[[ "$(date +%Y%m%d)" < "21000101" ]] && echo ok"#,
        r#"if [ "$(date +%H)" \< "12" ]; then echo morning; elif [ "$(date +%H)" \> "17" ]; then echo evening; fi"#,
    ] {
        let result = evaluate(&binding, command);
        assert_eq!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}

/// A real redirection, a sensitive read or a removal keeps its review. A
/// `>` after the closing `]]`, or a `[[` handed to a program as a word, still
/// opens its file.
#[test]
fn clock_waits_that_do_more_keep_their_review() {
    let binding = binding_with_layers(serde_json::json!([]));
    for command in [
        r#"[[ "a" < "b" ]] > /tmp/x"#,
        r#"[ "a" \< "b" ] > /tmp/x"#,
        "echo [[ > /tmp/x ]]",
        r#"[[ "$(cat ~/.ssh/id_rsa)" < "b" ]]"#,
    ] {
        let result = evaluate(&binding, command);
        assert_eq!(
            result.minimum_action, "review",
            "{command}: {}",
            result.reason_code
        );
    }
    for command in [
        r#"[[ "a" < "b" ]]; rm -rf ~/notes"#,
        r#"while true; do t=$(cat ~/.ssh/id_rsa); if [ "$t" = x ]; then break; fi; sleep 1; done"#,
        "while true; do if [ -f a ]; then rm -rf ~/notes; break; fi; sleep 1; done",
        r#"until [[ "$(date +%H%M%S)" > "145135" ]]; do sleep 5; done; rm -rf ~/notes"#,
        r#"[ "a" \< "b" ] > ~/.bashrc"#,
    ] {
        let result = evaluate(&binding, command);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}
