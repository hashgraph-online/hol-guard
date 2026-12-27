use super::{names_bare, only_binds, sets, status_for};

#[test]
fn only_the_named_variable_is_written_as_the_status() {
    for (text, expected) in [
        ("echo \"rc=$rc\"", "echo \"rc=$?\""),
        ("echo ${rc}x $rc", "echo $?x $?"),
        ("exit $rc", "exit $?"),
        ("echo $rcs ${rcs} $HOME rc", "echo $rcs ${rcs} $HOME rc"),
        ("echo ${rc:-x} $rc[1] $", "echo ${rc:-x} $rc[1] $"),
    ] {
        assert_eq!(status_for(text, "rc"), expected);
    }
}

#[test]
fn a_bare_use_of_the_name_is_seen() {
    for text in [
        "printf -v rc %s x",
        "rc=src",
        "read rc",
        "declare rc",
        "unset rc",
    ] {
        assert!(names_bare(text, "rc"), "{text}");
    }
    for text in ["echo $rc ${rc}", "echo $rcs rcs src", "exit $rc"] {
        assert!(!names_bare(text, "rc"), "{text}");
    }
}

#[test]
fn only_a_printf_target_sets_the_name() {
    let words = |text: &str| text.split(' ').map(String::from).collect::<Vec<_>>();
    for (executable, arguments) in [
        ("printf", "-v rc %s x"),
        ("printf", "-vrc %s x"),
        ("printf", "'-v' 'rc' %s x"),
        ("printf", "-v \"rc[0]\" %s x"),
        ("printf", "-v $name %s x"),
        ("printf", "$opt %s x"),
    ] {
        assert!(
            sets(Some(executable), &words(arguments), "rc"),
            "{arguments}"
        );
    }
    for (executable, arguments) in [
        ("printf", "'rc=%u\\n' \"$rc\""),
        ("printf", "rc=%s $rc"),
        ("echo", "-v rc"),
        ("printf", "-v rcs %s x"),
        ("printf", "'%u %s\\n' \"$rc\" -vrc"),
        ("printf", "-- -vrc x"),
    ] {
        assert!(
            !sets(Some(executable), &words(arguments), "rc"),
            "{arguments}"
        );
    }
}

/// Whether the first step of `command` only binds names nothing else uses. A
/// command the parser leaves without steps has none that qualifies.
fn first_step_only_binds(command: &str) -> bool {
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .unwrap();
    model
        .segments
        .first()
        .is_some_and(|step| only_binds(&model, step))
}

#[test]
fn a_literal_no_other_word_names_only_binds() {
    for command in [
        "A=1; python3 src/a.py",
        "A=1 && python3 src/a.py",
        "A=1\npython3 src/a.py",
        "A=1 B='two words'; python3 src/a.py",
        "F=src/a.py; python3 src/a.py",
        "rc=$?; python3 src/a.py",
        "LABEL='a>b'; python3 src/a.py",
        "LABEL=\"a > \\\"b\\\" | c\"; python3 src/a.py",
        "SEP=$'\\''; python3 src/a.py",
    ] {
        assert!(first_step_only_binds(command), "{command}");
    }
    // On Windows an unquoted `\` may be part of a path.
    let escaped = "LABEL=a\\>b; python3 src/a.py";
    assert_eq!(first_step_only_binds(escaped), cfg!(unix));
}

#[test]
fn a_name_still_in_use_keeps_the_step_unread() {
    for command in [
        "F=src/a.py; python3 $F",
        "F=src/a.py; python3 \"${F}\"",
        "F=src/a.py; python3 ${F:-x}",
        "F=src/a.py; python3 ${#F}",
        "F=1; echo $((F + 1))",
        "F=1; F=2; python3 src/a.py",
        "F=1; export F; python3 src/a.py",
        "F=1; read F; python3 src/a.py",
        "F=1; printf -vF %s x; python3 src/a.py",
        "F=1; unset F; python3 src/a.py",
    ] {
        assert!(!first_step_only_binds(command), "{command}");
    }
}

#[test]
fn a_step_that_does_more_than_bind_a_literal_is_not_one() {
    for command in [
        "A=$(cat notes.txt); python3 src/a.py",
        "A=`cat notes.txt`; python3 src/a.py",
        "A=$HOME; python3 src/a.py",
        "A=${B:=x}; python3 src/a.py",
        "A=1 > notes.txt; python3 src/a.py",
        "PATH=tools; python3 src/a.py",
        "HOME=/tmp; python3 src/a.py",
        "TMPDIR=/srv; python3 src/a.py",
        "LD_PRELOAD=./x.so; python3 src/a.py",
        "PYTHONPATH=lib; python3 src/a.py",
        "GIT_DIR=/srv/r; python3 src/a.py",
        "BASH_ENV=x; python3 src/a.py",
        "GH_TOKEN=x; python3 src/a.py",
        "A=1 python3 src/a.py",
    ] {
        assert!(!first_step_only_binds(command), "{command}");
    }
}

#[test]
fn a_quoted_name_starts_a_program_instead_of_binding() {
    for command in [
        "'A=1' && python3 src/a.py",
        "\"A=1\"; python3 src/a.py",
        "\"A\"=1; python3 src/a.py",
        "A\\=1; python3 src/a.py",
        "A=1 'B=2'; python3 src/a.py",
        "A=1 B\\=2; python3 src/a.py",
    ] {
        assert!(!first_step_only_binds(command), "{command}");
    }
}

#[test]
fn a_redirect_joined_to_the_value_is_seen() {
    for command in [
        "A=1>notes.txt; python3 src/a.py",
        "A='1'>notes.txt; python3 src/a.py",
        "A=\"1\" 2>notes.txt; python3 src/a.py",
        "A=1 <notes.txt; python3 src/a.py",
    ] {
        assert!(!first_step_only_binds(command), "{command}");
    }
}

#[test]
fn a_name_the_sandbox_sets_keeps_the_step_unread() {
    for command in [
        "COREPACK_ENABLE_AUTO_PIN=1; pnpm test",
        "COREPACK_ENABLE_NETWORK=1; pnpm test",
        "UV_CACHE_DIR=.cache; python3 src/a.py",
        "npm_config_cache=.cache; npm test",
        "RUFF_CACHE_DIR=.cache; python3 src/a.py",
        "GOPROXY=direct; python3 src/a.py",
        "CARGO_NET_OFFLINE=false; python3 src/a.py",
        "A=1 UV_CACHE_DIR=.cache; python3 src/a.py",
        "UV_CACHE_DIR=$?; uv run pytest",
        "HOME=$?; python3 src/a.py",
    ] {
        assert!(!first_step_only_binds(command), "{command}");
    }
    assert!(first_step_only_binds("rc=$?; python3 src/a.py"));
}

#[test]
fn a_box_setting_is_seen_on_the_issued_text_without_executing_it() {
    for (command, expected) in [
        ("UV_CACHE_DIR=.cache; python3 test_calc.py", true),
        ("UV_CACHE_DIR=$?; python3 test_calc.py", true),
        ("A=1 UV_CACHE_DIR=.cache; python3 test_calc.py", true),
        ("COREPACK_ENABLE_NETWORK=1; ls", true),
        ("D=1; python3 test_calc.py", false),
        ("echo 'UV_CACHE_DIR=.cache'", false),
    ] {
        let model = crate::parse_command(&crate::CommandModelRequestV1 {
            command: command.to_owned(),
            dialect: "posix".into(),
            transport: "shell_string".into(),
            extraction_provenance: "pre-tool-generic".into(),
        })
        .unwrap();
        assert_eq!(
            super::changes_box_setting(&model, Some(command)),
            expected,
            "{command}"
        );
    }
}

#[test]
fn only_a_proved_whole_quoted_word_is_not_a_box_assignment() {
    let parse = |command: &str| {
        crate::parse_command(&crate::CommandModelRequestV1 {
            command: command.to_owned(),
            dialect: "posix".into(),
            transport: "shell_string".into(),
            extraction_provenance: "pre-tool-generic".into(),
        })
        .unwrap()
    };
    for command in [
        "'UV_CACHE_DIR=.cache' || ls",
        "\"UV_CACHE_DIR=.cache\" || ls",
    ] {
        let model = parse(command);
        // Exercise the actual ambiguity: the parser erased the quotes.
        assert!(model.segments[0].executable.is_none(), "{command}");
        assert_eq!(model.segments[0].environment_names, ["UV_CACHE_DIR"]);
        assert_eq!(model.segments[0].tokens, ["UV_CACHE_DIR=.cache"]);
        assert!(
            !super::changes_box_setting(&model, Some(command)),
            "{command}"
        );
        assert!(super::changes_box_setting(&model, None), "{command}");

        // Never trust a projected model, a stale raw spelling or a changed span.
        let mut uncertain = model.clone();
        uncertain.exact_raw_text = false;
        assert!(super::changes_box_setting(&uncertain, Some(command)));
        uncertain = model.clone();
        uncertain.confidence = "uncertain".into();
        assert!(super::changes_box_setting(&uncertain, Some(command)));
        uncertain = model.clone();
        uncertain.segments[0].span.start += 1;
        assert!(super::changes_box_setting(&uncertain, Some(command)));
        assert!(super::changes_box_setting(
            &model,
            Some("UV_CACHE_DIR=.cache || ls")
        ));
        uncertain = model.clone();
        uncertain.segments[0].text = "UV_CACHE_DIR=.cache".into();
        assert!(super::changes_box_setting(&uncertain, Some(command)));
        uncertain = model.clone();
        uncertain.uncertainty_reason = Some("fixture".into());
        assert!(super::changes_box_setting(&uncertain, Some(command)));
    }
    for command in [
        "UV_CACHE_DIR='.cache'; ls",
        "UV_CACHE_DIR=\".cache\"; ls",
        "'UV_CACHE_DIR'=.cache || ls",
        "UV_CACHE_DIR'=.cache' || ls",
        "'UV_CACHE_DIR=.cache''x' || ls",
        "'UV_CACHE_DIR=.cache' A=1; ls",
        "A=1 UV_CACHE_DIR='.cache'; ls",
        "'UV_CACHE_DIR=.cache' || UV_CACHE_DIR='.cache'; ls",
    ] {
        let model = parse(command);
        assert!(model.segments[0].executable.is_none(), "{command}");
        assert!(
            model.segments[0]
                .environment_names
                .iter()
                .any(|name| name == "UV_CACHE_DIR"),
            "{command}"
        );
        assert!(
            super::changes_box_setting(&model, Some(command)),
            "{command}"
        );
    }
}
