use super::super::evaluate_pre_tool_with_context;
use crate::CommandModelRequestV1;

fn decision(command: &str) -> (String, String, String) {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .unwrap();
    let root = root.to_str().unwrap();
    let request = CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    };
    let decision = evaluate_pre_tool_with_context(&request, Some(root), Some(root)).unwrap();
    (
        decision.minimum_action,
        decision.reason_code,
        decision.reason,
    )
}

#[test]
fn an_in_place_edit_points_the_agent_at_its_file_edit_tool() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .unwrap();
    let root = root.to_str().unwrap();
    let chained = format!(
        "cd {root} && perl -pi -e 's/old_name/new_name/g' src/lib.rs && python -m pytest -q"
    );
    let cases = [
        (chained.as_str(), "perl", true),
        ("perl -i.bak -pe 's/a/b/' src/lib.rs", "perl", false),
        ("sed -i 's/a/b/g' src/lib.rs", "sed", false),
        (
            "sed -Ei.orig 's/a+/b/' src/lib.rs && cargo test",
            "sed",
            true,
        ),
        ("sed --in-place -e 's/a/b/' src/lib.rs", "sed", false),
        ("sed 's/a/b/' -i src/lib.rs", "sed", false),
        ("perl -0pi -e 's/a/b/g' src/lib.rs", "perl", false),
        ("perl -0777 -lpi -e 's/a/b/g' src/lib.rs", "perl", false),
        ("perl -I lib -pi -e 's/a/b/' src/lib.rs", "perl", false),
        ("perl -e 's/a/b/' -i src/lib.rs", "perl", false),
    ];
    for (command, editor, chain) in cases {
        let (action, code, reason) = decision(command);
        assert_eq!(action, "review", "{command}");
        assert_eq!(code, "native_command_review_required", "{command}");
        assert!(
            reason.contains(&format!("because `{editor} -i` rewrites files in place")),
            "{command}: {reason}"
        );
        assert!(
            reason.contains("your file edit tool"),
            "{command}: {reason}"
        );
        assert_eq!(
            reason.contains("run the other steps as separate commands"),
            chain,
            "{command}: {reason}"
        );
    }
}

#[test]
fn other_sed_and_perl_runs_keep_their_reason() {
    for command in [
        "perl -e 'print 1' && make build",
        "sed -e 's/i/j/' src/lib.rs > out.txt",
        "perl -I lib script.pl",
        "perl tools/rename.pl -i src/lib.rs",
        "sed -f -i src/lib.rs",
        "sed --file -i src/lib.rs",
        "perl -e 'print 1' src/lib.rs -i",
        "perl -0777 -ne 'print' src/lib.rs",
    ] {
        let (_, _, reason) = decision(command);
        assert!(
            !reason.contains("rewrites files in place"),
            "{command}: {reason}"
        );
    }
}

#[test]
fn an_xargs_rename_names_the_spellings_that_run_without_review() {
    for command in [
        "rg -l '_reset' tests | xargs sed -i 's/_reset/_reset_impl/g'",
        "grep -rl old src | xargs sed -i.bak 's/old/new/g'",
        "rg -l old src | xargs -r sed -i -e 's/old/new/g'",
        "rg -l '_reset' --glob '!*.pyc' | xargs sed -i 's/_reset/_reset_impl/g' && rg -n '_reset' src tests docs",
        "cd src; rg -l old | xargs sed -i 's/old/new/g'",
    ] {
        let (action, code, reason) = decision(command);
        assert_eq!(action, "review", "{command}");
        assert_eq!(code, "native_command_review_required", "{command}");
        assert!(
            reason.contains("because `xargs` hands `sed -i` file names"),
            "{command}: {reason}"
        );
        assert!(
            reason.contains("your file edit tool"),
            "{command}: {reason}"
        );
        assert!(!reason.contains("Splitting it"), "{command}: {reason}");
    }
    assert!(super::xargs_edit_reason(true).contains("xargs -0 sed -i.bak"));
    assert!(super::xargs_edit_reason(true).contains("where your agent supports"));
    assert!(!super::xargs_edit_reason(false).contains("sandbox"));
}

#[test]
fn other_xargs_runs_keep_their_reason() {
    for command in [
        "rg -l old src | xargs sed 's/old/new/g'",
        "rg -l old src | xargs rm",
        "rg -l old src | xargs -I{} sed -i 's/a/b/' {}",
        "rg -l old src | xargs sh -c 'sed -i s/a/b/ \"$@\"' _",
    ] {
        let (_, _, reason) = decision(command);
        assert!(!reason.contains("`xargs` hands"), "{command}: {reason}");
    }
}
