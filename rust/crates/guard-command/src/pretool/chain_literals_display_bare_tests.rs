use super::super::DISPLAY_VALUE;
use super::{decodes, numbered_escape, spells_pattern};
use crate::native_command_controls::CompiledNativeCommandControls;
use crate::native_command_program::packaged_command_program;
use guard_contracts::NativeCommandControlBindingV1;
use serde_json::json;

fn projected(command: &str) -> Option<String> {
    crate::pretool::generic::chain_literals::inert::project(command, |_| true)
}

/// Whether the bodies of one word could print a path pattern.
fn refused(bodies: &[&str]) -> bool {
    bodies
        .iter()
        .any(|body| numbered_escape(body) || decodes(body))
        || spells_pattern(bodies)
}

#[test]
fn a_printed_value_needs_no_quotes() {
    for (command, expected) in [
        ("echo $(cat x)", "echo V"),
        ("echo $(cat x) $(cat y)", "echo V V"),
        ("echo -n count=$(ls | wc -l); ls", "echo -n count=V; ls"),
        ("echo v$(cat x).$(cat y) done", "echo vV.V done"),
        ("printf '%s\\n' $(git ls-files)", "printf '%s\\n' V"),
        ("ls && echo \"head\" $(git log)", "ls && echo \"head\" V"),
        // What follows the print is still judged on the projected text.
        ("echo $(cat x) | sh", "echo V | sh"),
        ("echo $(cat x) > out.txt", "echo V > out.txt"),
        ("echo $(cat 'a*.txt')", "echo V"),
    ] {
        let expected = expected.replace('V', DISPLAY_VALUE);
        assert_eq!(projected(command), Some(expected), "{command}");
    }
}

#[test]
fn a_bare_value_that_is_more_than_printed_stays_opaque() {
    for command in [
        "printf $(cat x)",
        "printf %s$(cat x)",
        "printf '%d' $(cat x)",
        "printf -v n $(cat x)",
        "echo $(cat x)*",
        "echo /srv/$(cat x)",
        "echo ~$(cat x)",
        "echo {a,$(cat x)}",
        "echo 'a'$(cat x)",
        "echo a\\ $(cat x)",
        "echo hi >$(cat x)",
        "$(cat x)",
        "rm $(cat x)",
        "cd sub; echo hi; cd $(cat x)",
        "echo $(printf '%s' '/srv/*')",
        "echo $(printf %s /srv/\\*)",
        "echo $(printf /srv/)$(printf '*')",
        "echo $(printf /srv/)x$(printf '*')",
        "echo $(printf '*')$(printf /srv/)",
    ] {
        assert_eq!(projected(command), None, "{command}");
    }
}

#[test]
fn only_a_quoted_path_pattern_is_printed_as_one() {
    for body in [
        "printf '/a/*'",
        "echo \"/a/?\"",
        "echo /a/\\[b",
        "awk 'BEGIN{print \"/a/*\"}'",
        // A numbered escape prints the slash or the pattern character.
        "printf '%b' '\\057a\\057*'",
        "printf '\\x2fa\\x2f*'",
        "echo -e '\\u002fa/b'",
        // So does a program that decodes its input.
        "echo 2f612f2a | xxd -r -p",
        "echo L2EvKg== | base64 -d",
        "jq -nr '\"L2EvKg==\" | @base64d'",
        "jq -nr '[47,97,47,42] | implode'",
        "echo L2EvKg== | bas\"e64\" -d",
        "awk 'BEGIN{printf \"%ca%c*\", 47, 47}'",
    ] {
        assert!(refused(&[body]), "{body}");
    }
    for body in [
        "ls src/*.rs",
        "grep -c 'a*' notes",
        "cat /a/b",
        "git log -1 --format=%cd",
        "tr -d '\\n' < notes",
        "sed 's/\\(a\\)b/\\1/' notes",
    ] {
        assert!(!refused(&[body]), "{body}");
    }
}

fn controls() -> CompiledNativeCommandControls {
    let program = packaged_command_program().unwrap();
    let mut binding: NativeCommandControlBindingV1 = serde_json::from_value(json!({
        "schema": "guard.native-command-control-binding.v1",
        "program_digest": program.program_digest, "catalog_digest": program.catalog_digest,
        "trust_digest": program.trust_digest, "health": "protected",
        "revision": 1, "managed_revision": 0, "effective_digest": "", "layers": []
    }))
    .unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    CompiledNativeCommandControls::new(&binding).unwrap()
}

fn verdict(command: &str) -> (String, String) {
    let folder = tempfile::tempdir().unwrap();
    let root = folder.path().canonicalize().unwrap();
    std::fs::create_dir(root.join("src")).unwrap();
    for name in ["src/one.ts", "src/two.ts", "steps.txt"] {
        std::fs::write(root.join(name), "text\n").unwrap();
    }
    let result = crate::pretool::evaluate_pre_tool_envelope_with_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls()),
        None,
        Some("/Users/nobody"),
        root.to_str(),
    );
    (result.minimum_action, result.reason_code)
}

/// The quoted spelling runs wherever the sandbox or a tracked folder lets its
/// inner reads run, so the bare spelling must get that same answer.
#[test]
fn a_read_printed_without_quotes_is_judged_like_the_quoted_one() {
    for (bare, quoted) in [
        ("echo $(cat steps.txt)", "echo \"$(cat steps.txt)\""),
        (
            "echo files: $(ls src | wc -l); ls src",
            "echo files: \"$(ls src | wc -l)\"; ls src",
        ),
        (
            "echo $(git rev-parse HEAD) $(git branch --show-current)",
            "echo \"$(git rev-parse HEAD)\" \"$(git branch --show-current)\"",
        ),
    ] {
        assert_eq!(verdict(bare), verdict(quoted), "{bare}");
        assert!(projected(bare).is_some(), "{bare}");
    }
}

#[test]
fn a_print_that_does_more_than_show_a_read_is_not_allowed() {
    for command in [
        "echo $(rm -rf ~/notes)",
        "echo $(rm src/one.ts)",
        "echo $(cat steps.txt) | sh",
        "echo $(cat steps.txt) > ~/.zshrc",
        "printf $(cat steps.txt)",
        "echo $(cat ~/.ssh/id_rsa)",
        "echo $(printf '%s' '/root/.ssh/*')",
        "echo $(env)",
    ] {
        assert_ne!(verdict(command).0, "allow", "{command}");
    }
}

#[test]
fn a_pattern_is_read_from_the_whole_word_and_no_further() {
    for command in [
        "echo $(ls /tmp)$(date)",
        "echo $(ls /srv) $(printf '*')",
        "echo $(printf '*') $(ls /srv)",
    ] {
        assert!(projected(command).is_some(), "{command}");
    }
}

#[test]
fn a_decoder_is_not_read_across_two_bodies() {
    assert!(!refused(&["printf '%s' %", "cat steps"]));
    assert!(refused(&["printf /srv/", "printf '*'"]));
}
