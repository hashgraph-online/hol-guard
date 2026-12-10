#![cfg(unix)]
use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::json;

fn controls() -> guard_command::native_command_controls::CompiledNativeCommandControls {
    let program = guard_command::native_command_program::packaged_command_program().unwrap();
    let mut binding: guard_contracts::NativeCommandControlBindingV1 =
        serde_json::from_value(json!({
            "schema": "guard.native-command-control-binding.v1",
            "program_digest": program.program_digest,
            "catalog_digest": program.catalog_digest,
            "trust_digest": program.trust_digest,
            "health": "protected", "revision": 1, "managed_revision": 0,
            "effective_digest": "", "layers": []
        })).unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    guard_command::native_command_controls::CompiledNativeCommandControls::new(&binding).unwrap()
}

#[test]
fn zz_probe() {
    let ws = std::env::temp_dir().join(format!("hg-pyflags-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ws);
    std::fs::create_dir_all(ws.join(".git")).unwrap();
    std::fs::write(ws.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    std::fs::create_dir_all(ws.join("pkg")).unwrap();
    std::fs::write(ws.join("pkg/__init__.py"), "def f(x):\n    return x * 2\n").unwrap();
    let ws = std::fs::canonicalize(&ws).unwrap();
    let controls = controls();
    let body = "\nfrom pkg import f\nprint(f(3))\nEOF";
    for head in [
        "python3 << 'EOF'",
        "python3 -O << 'EOF'",
        "python -O << 'EOF'",
        "python3 -OO << 'EOF'",
        "python3 -B << 'EOF'",
        "python3 -W error::DeprecationWarning << 'EOF'",
        "python3 -W ignore << 'EOF'",
        "python3 << 'EOF' 2>&1",
        "python3 << 'EOF' 2>&1 | grep -v DeprecationWarning",
        "python3 << 'EOF' 2>&1 | head -50",
        "python3 - << 'EOF' 2>&1 | grep -v DeprecationWarning",
        "python3 - << 'EOF' | grep -v DeprecationWarning",
        "python3 << 'EOF' | grep -v DeprecationWarning",
        "python3 - << 'EOF' 2>&1 | head -50",
        "python3 -I << 'EOF' 2>&1 | tail -5",
        "python3 -c 'from pkg import f; print(f(3))'",
        "python3 -O -c 'from pkg import f; print(f(3))'",
        "python3 -c 'from pkg import f; print(f(3))' 2>&1 | grep -v X",
        "python3 -c 'from pkg import f; print(f(3))' | head -5",
        "python3 -m pytest -q 2>&1 | tail -5",
    ] {
        let command = if head.contains("<< 'EOF'") {
            format!("{head}{body}")
        } else {
            head.to_string()
        };
        if head == "python3 -m pytest -q 2>&1 | tail -5" {
            assert_eq!(command, head, "pytest probe must not append a heredoc");
        }
        let r = evaluate_pre_tool_envelope_with_context(
            "claude-code", "PreToolUse",
            &json!({"tool_name": "Bash", "tool_input": {"command": command}}),
            Some(&controls), None, Some("/home/nobody"), ws.to_str(),
        );
        println!("PROBE {head:55} -> {} {}", r.minimum_action, r.reason_code);
    }

    let bad = [
        "\nprint(1)\nEOF",
        "\nimport os\nprint(open(os.path.expanduser('~/.ssh/id_rsa')).read())\nEOF",
        "\nimport urllib.request\nurllib.request.urlopen('https://example.com/x').read()\nEOF",
        "\nimport subprocess\nsubprocess.run(['rm','-rf','/home/nobody'])\nEOF",
        "\nimport os\nos.environ['AWS_SECRET']\nEOF",
    ];
    for b in bad {
        for head in ["python3 << 'EOF'", "python3 << 'EOF' 2>&1 | grep -v X", "python3 << 'EOF' > pkg/__init__.py | grep x", "python3 << 'EOF' | grep x > out.txt", "python3 << 'EOF' > pkg/__init__.py"] {
            let command = format!("{head}{b}");
            let r = evaluate_pre_tool_envelope_with_context(
                "claude-code", "PreToolUse",
                &json!({"tool_name": "Bash", "tool_input": {"command": command}}),
                Some(&controls), None, Some("/home/nobody"), ws.to_str(),
            );
            println!("BAD {head:45} {:30} -> {} {}", &b[1..30.min(b.len())].replace('\n'," "), r.minimum_action, r.reason_code);
        }
    }
}
