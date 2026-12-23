use serde::Deserialize;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

use super::StructuredMatcher;
use crate::command_operand_matchers::OperandMatcher;
use crate::{CanonicalCommandV1, CommandSegmentV1, CommandSpanV1};

type SegmentInput = (Option<String>, Vec<String>, Vec<String>);

#[derive(Deserialize)]
struct OracleDefinition {
    op: String,
    config: Value,
}

#[derive(Deserialize)]
struct OracleCase {
    m: usize,
    s: Vec<SegmentInput>,
    matches: Vec<usize>,
}

#[derive(Deserialize)]
struct Oracle {
    matchers: Vec<OracleDefinition>,
    cases: Vec<OracleCase>,
}

fn command(segments: Vec<SegmentInput>) -> CanonicalCommandV1 {
    CanonicalCommandV1 {
        exact_raw_text: false,
        normalized_text: String::new(),
        dialect: "argv".into(),
        transport: "argv".into(),
        extraction_provenance: "specialized-matcher-oracle".into(),
        wrapper_chain: Vec::new(),
        segments: segments
            .into_iter()
            .enumerate()
            .map(
                |(index, (executable, arguments, environment_names))| CommandSegmentV1 {
                    text: String::new(),
                    tokens: Vec::new(),
                    executable,
                    arguments,
                    environment_names,
                    wrapper_chain: Vec::new(),
                    path_overridden: false,
                    execution_context: "top".into(),
                    pipeline_index: index,
                    span: CommandSpanV1 {
                        source: "normalized".into(),
                        start: 0,
                        end: 0,
                    },
                },
            )
            .collect(),
        confidence: "exact".into(),
        uncertainty_reason: None,
        path_overridden: false,
        parser_profile: "oracle.v1".into(),
        security_identity: String::new(),
    }
}

fn segment(executable: &str, arguments: &[&str], names: &[&str]) -> SegmentInput {
    (
        Some(executable.into()),
        arguments
            .iter()
            .map(|argument| (*argument).into())
            .collect(),
        names.iter().map(|name| (*name).into()).collect(),
    )
}

#[test]
fn matches_python_specialized_oracle_for_all_eight_operations() {
    let oracle: Oracle =
        serde_json::from_str(include_str!("../../testdata/specialized-matchers.v1.json")).unwrap();
    assert_eq!(oracle.cases.len(), 1571);
    for (index, case) in oracle.cases.into_iter().enumerate() {
        let definition = &oracle.matchers[case.m];
        let model = command(case.s);
        let result = match StructuredMatcher::from_config(&definition.op, definition.config.clone())
        {
            Ok(matcher) => matcher.match_segments(&model),
            Err("unsupported_structured_matcher") => {
                OperandMatcher::from_config(&definition.op, definition.config.clone())
                    .unwrap()
                    .match_segments(&model)
            }
            Err(error) => panic!("oracle config {index}: {error}"),
        };
        assert_eq!(
            result,
            Ok(case.matches),
            "oracle case {index}, operation {}, arguments {:?}",
            definition.op,
            model.segments
        );
    }
}

#[test]
fn rejects_unknown_fields_and_invalid_matcher_grammars_before_admission() {
    let oracle: Oracle =
        serde_json::from_str(include_str!("../../testdata/specialized-matchers.v1.json")).unwrap();
    for definition in oracle.matchers {
        for field in ["unexpected", "all_value_options", "ordered_options"] {
            let mut config = definition.config.clone();
            config[field] = json!([]);
            assert!(StructuredMatcher::from_config(&definition.op, config.clone()).is_err());
            assert!(OperandMatcher::from_config(&definition.op, config).is_err());
        }
        for executables in [json!([]), json!([" ", "\u{1c}"]), json!("tool"), json!([0])] {
            let mut config = definition.config.clone();
            config["executables"] = executables;
            assert!(StructuredMatcher::from_config(&definition.op, config.clone()).is_err());
            assert!(OperandMatcher::from_config(&definition.op, config).is_err());
        }
    }
    for count in [json!(-1), json!(0), json!(true), json!(1.5), json!("2")] {
        assert!(StructuredMatcher::from_config(
            "leading-operand-count.v1",
            json!({"executables":["tool"], "minimum_operands":count})
        )
        .is_err());
        assert!(OperandMatcher::from_config(
            "trailing-operand-host-target.v1",
            json!({"executables":["tool"], "minimum_operands":count})
        )
        .is_err());
    }
    for config in [
        json!({"executables":["tool"]}),
        json!({"executables":["tool"], "required_flags":[]}),
        json!({"executables":["tool"], "required_flags":[" "]}),
    ] {
        assert!(OperandMatcher::from_config("operand-gated-flags.v1", config).is_err());
    }
    assert!(OperandMatcher::from_config(
        "trailing-operand-prefix.v1",
        json!({"executables":["tool"],"operand_prefixes":[""]})
    )
    .is_err());
    assert!(StructuredMatcher::from_config(
        "subcommand-operand-prefix.v1",
        json!({"executables":["tool"],"subcommands":["push"],"operand_prefixes":["@"],
               "leading_operands_to_skip":-1})
    )
    .is_err());
    assert!(StructuredMatcher::from_config("leading-operand-count.v2", json!({})).is_err());
    assert!(OperandMatcher::from_config("trailing-operand-prefix.v2", json!({})).is_err());
}

#[test]
fn options_after_the_destination_are_not_a_remote_command() {
    let matcher = |executable: &str, forbidden: Value| {
        StructuredMatcher::from_config(
            "leading-operand-count.v1",
            json!({"executables":[executable], "minimum_operands":2, "forbidden_flags":forbidden,
                   "options_with_values":["-F", "-p"]}),
        )
        .unwrap()
    };
    let lines: [&[&str]; 6] = [
        &["host", "-p", "22"],
        &["host", "-p", "22", "uptime"],
        &["host", "--", "uptime"],
        &["host", "-Fconf", "uptime"],
        &["host", "grep", "-F", "x"],
        &["host", "-v"],
    ];
    let read = |executable: &str, forbidden: Value| {
        let segments = lines
            .iter()
            .map(|line| segment(executable, line, &[]))
            .collect();
        matcher(executable, forbidden).match_segments(&command(segments))
    };
    assert_eq!(read("ssh", json!([])), Ok(vec![1, 2, 3, 4]));
    assert_eq!(read("ssh", json!(["-F"])), Ok(vec![1, 2, 4]));
    // Other clients stop reading options at the first operand.
    assert_eq!(read("tool", json!(["-F"])), Ok(vec![0, 1, 2, 3, 4, 5]));
}

#[test]
fn an_upper_operand_limit_matches_only_commands_that_name_nothing_more() {
    let config = |maximum: Value| {
        json!({"executables":["tool"], "minimum_operands":1, "maximum_operands":maximum,
               "options_with_values":["-p"]})
    };
    let matcher =
        StructuredMatcher::from_config("leading-operand-count.v1", config(json!(1))).unwrap();
    assert_eq!(
        matcher.match_segments(&command(vec![
            segment("tool", &["host"], &[]),
            segment("tool", &["-p", "22", "host"], &[]),
            segment("tool", &["host", "uptime"], &[]),
            segment("tool", &["-p", "22"], &[]),
        ])),
        Ok(vec![0, 1])
    );
    // Without a limit, or with `null`, any number of operands matches.
    let open =
        StructuredMatcher::from_config("leading-operand-count.v1", config(json!(null))).unwrap();
    assert_eq!(
        open.match_segments(&command(vec![segment("tool", &["host", "uptime"], &[])])),
        Ok(vec![0])
    );
    for maximum in [json!(0), json!(-1), json!("1")] {
        assert!(
            StructuredMatcher::from_config("leading-operand-count.v1", config(maximum)).is_err()
        );
    }
}

#[test]
fn unsupported_unicode_case_mapping_is_error_not_a_negative_match() {
    let config = json!({"executables":["tool"],"minimum_operands":1});
    let matcher = StructuredMatcher::from_config("leading-operand-count.v1", config).unwrap();
    for (executable, arguments) in [("tÖol", vec!["source"]), ("tool", vec!["--SÄFE", "source"])]
    {
        assert_eq!(
            matcher.match_segments(&command(vec![segment(executable, &arguments, &[])])),
            Err("unsupported_unicode_case_mapping")
        );
    }
    assert!(matches!(
        StructuredMatcher::from_config(
            "leading-operand-count.v1",
            json!({"executables":["K"],"minimum_operands":1})
        ),
        Err("unsupported_unicode_case_mapping")
    ));
    let matcher = StructuredMatcher::from_config(
        "environment-name.v1",
        json!({"executables":["tool"],"environment_names":["SS"]}),
    )
    .unwrap();
    assert_eq!(
        matcher.match_segments(&command(vec![segment("tool", &[], &["ß"])])),
        Err("unsupported_unicode_case_mapping")
    );
    let matcher = StructuredMatcher::from_config(
        "option-value-key.v1",
        json!({"executables":["tool"],"option_names":["-o"],"value_keys":["key"]}),
    )
    .unwrap();
    assert_eq!(
        matcher.match_segments(&command(vec![segment("tool", &["-o", "KEY=Σ"], &[])])),
        Err("unsupported_unicode_case_mapping")
    );
}

#[test]
fn opaque_unicode_operands_and_python_whitespace_are_supported() {
    let matcher = OperandMatcher::from_config(
        "trailing-operand-prefix.v1",
        json!({"executables":["\u{1c}TOOL\u{85}"],"operand_prefixes":["界:"]}),
    )
    .unwrap();
    assert_eq!(
        matcher.match_segments(&command(vec![segment("tool", &["source", "界:先"], &[])])),
        Ok(vec![0])
    );
    let matcher = OperandMatcher::from_config(
        "trailing-operand-host-target.v1",
        json!({"executables":["tool"]}),
    )
    .unwrap();
    assert_eq!(
        matcher.match_segments(&command(vec![
            segment("tool", &["source", "\u{345}:path"], &[]),
            segment("tool", &["source", "é:path"], &[]),
            segment("tool", &["source", "host\u{1c}name:path"], &[]),
            segment("tool", &["source", "[ ]:path"], &[]),
        ])),
        Ok(vec![0, 3])
    );
}

#[test]
fn expired_deadline_never_returns_empty_or_partial_evidence() {
    let oracle: Oracle =
        serde_json::from_str(include_str!("../../testdata/specialized-matchers.v1.json")).unwrap();
    for definition in oracle.matchers {
        for model in [
            command(Vec::new()),
            command(vec![segment("tool", &["source", "s3://bucket"], &[])]),
        ] {
            let expired = Some(Instant::now());
            let future = Some(Instant::now() + Duration::from_secs(10));
            match StructuredMatcher::from_config(&definition.op, definition.config.clone()) {
                Ok(matcher) => {
                    assert_eq!(
                        matcher.match_segments_with_deadline(&model, expired),
                        Err("matcher_deadline_exceeded")
                    );
                    assert_eq!(
                        matcher.match_segments_with_deadline(&model, future),
                        matcher.match_segments(&model)
                    );
                }
                Err("unsupported_structured_matcher") => {
                    let matcher =
                        OperandMatcher::from_config(&definition.op, definition.config.clone())
                            .unwrap();
                    assert_eq!(
                        matcher.match_segments_with_deadline(&model, expired),
                        Err("matcher_deadline_exceeded")
                    );
                    assert_eq!(
                        matcher.match_segments_with_deadline(&model, future),
                        matcher.match_segments(&model)
                    );
                }
                Err(error) => panic!("invalid oracle config: {error}"),
            }
        }
    }
}

#[test]
fn option_value_key_reads_openssh_keyword_separators() {
    let matcher = StructuredMatcher::from_config(
        "option-value-key.v1",
        json!({
            "executables":["ssh"],
            "option_names":["-o"],
            "value_keys":["setenv","controlpersist"],
            "ignored_values":["no"]
        }),
    )
    .unwrap();
    for setting in [
        "SetEnv EXAMPLE_TOKEN=example-value",
        "SetEnv=EXAMPLE_TOKEN=example-value",
        "ControlPersist = 10m",
        "ControlPersist =10m",
        "ControlPersist\t10m",
    ] {
        assert_eq!(
            matcher.match_segments(&command(vec![segment(
                "ssh",
                &["-o", setting, "web-1"],
                &[]
            )])),
            Ok(vec![0]),
            "{setting}"
        );
    }
    for setting in [
        "ControlPersist = no",
        "ControlPersist no",
        "ControlPersist = \"no\"",
        "ControlPersist='no'",
        "SetEnvironment=x",
    ] {
        assert_eq!(
            matcher.match_segments(&command(vec![segment(
                "ssh",
                &["-o", setting, "web-1"],
                &[]
            )])),
            Ok(vec![]),
            "{setting}"
        );
    }
}

#[test]
fn option_value_key_forbidden_flags_stop_at_the_remote_command() {
    let matcher = StructuredMatcher::from_config(
        "option-value-key.v1",
        json!({
            "executables":["ssh"],
            "option_names":["-o"],
            "value_keys":["sendenv"],
            "forbidden_flags":["-O"],
            "cluster_options_with_values":["-O","-S","-o"]
        }),
    )
    .unwrap();
    for arguments in [
        &["-o", "SendEnv=*", "web-1", "true", "-O"][..],
        &["-o", "SendEnv=*", "web-1", "--", "-O", "exit"][..],
        &["-S", "/tmp/ctl", "-o", "SendEnv=*", "web-1", "echo", "-O"][..],
        &["-o", "SendEnv=*", "-vS", "-O", "web-1"][..],
        // A word that may be a setting counts, and hides none after it.
        &["-S", "-oSendEnv=*", "web-1"][..],
        &["-vS", "-oSendEnv=*", "web-1"][..],
        &["-o", "SendEnv=*", "-vS", "-O", "web-1", "true"][..],
    ] {
        assert_eq!(
            matcher.match_segments(&command(vec![segment("ssh", arguments, &[])])),
            Ok(vec![0]),
            "{arguments:?}"
        );
    }
    for arguments in [
        &["-O", "exit", "-o", "SendEnv=*", "web-1"][..],
        &["-S", "/tmp/ctl", "-o", "SendEnv=*", "web-1", "-O", "exit"][..],
        &["-o", "SendEnv=*", "-Oexit", "web-1"][..],
        &["web-1", "printf", "-o", "SendEnv=*"][..],
    ] {
        assert_eq!(
            matcher.match_segments(&command(vec![segment("ssh", arguments, &[])])),
            Ok(vec![]),
            "{arguments:?}"
        );
    }
}

#[test]
fn option_value_key_reads_a_word_after_a_value_option_both_ways() {
    let matcher = StructuredMatcher::from_config(
        "option-value-key.v1",
        json!({
            "executables":["ssh"],
            "option_names":["-o"],
            "value_keys":["stricthostkeychecking"],
            "ignored_values":["yes"],
            "cluster_options_with_values":["-B","-i","-o"]
        }),
    )
    .unwrap();
    let strict = "-oStrictHostKeyChecking=yes";
    let open = "-oStrictHostKeyChecking=no";
    for (arguments, expected) in [
        (&["-i", strict, open, "web-1"][..], vec![0]),
        (&["-vi", strict, open, "web-1"][..], vec![0]),
        (&["-B", open, "web-1"][..], vec![0]),
        (&["-i", "key.pem", strict, open, "web-1"][..], vec![]),
        (&["-ikey.pem", strict, open, "web-1"][..], vec![]),
    ] {
        assert_eq!(
            matcher.match_segments(&command(vec![segment("ssh", arguments, &[])])),
            Ok(expected),
            "{arguments:?}"
        );
    }
}
