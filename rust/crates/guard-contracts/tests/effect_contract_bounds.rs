//! The typed checks refuse what the published schemas refuse: empty or
//! oversized text, repeated or too many list items, and malformed patterns.

use guard_contracts::*;

const CLASS: &str =
    include_str!("../../../../contracts/effects/examples/effect-class.v1.example.json");
const RECORD: &str =
    include_str!("../../../../contracts/effects/examples/effect-record.v1.example.json");
const POLICY: &str =
    include_str!("../../../../contracts/effects/examples/effect-policy.v1.example.json");
const PROFILE: &str =
    include_str!("../../../../contracts/effects/examples/harness-profile.v1.example.json");
const PATHS: &str =
    include_str!("../../../../contracts/effects/examples/path-classes.v1.example.json");

fn class() -> EffectClassV1 {
    serde_json::from_str(CLASS).expect("class")
}

fn condition(id: &str) -> EffectConditionV1 {
    EffectConditionV1 {
        id: id.to_string(),
        summary: "A synthetic condition.".to_string(),
    }
}

#[test]
fn a_class_summary_must_be_present_and_short() {
    let mut empty = class();
    empty.summary = String::new();
    assert!(empty.check().is_err());
    let mut long = class();
    long.summary = "a".repeat(241);
    assert!(long.check().is_err());
    long.summary = "a".repeat(240);
    assert_eq!(long.check(), Ok(()));
}

#[test]
fn class_conditions_are_distinct_bounded_and_named() {
    let mut repeated = class();
    repeated.conditions = vec![condition("same-check"), condition("same-check")];
    assert!(repeated.check().is_err());
    let mut many = class();
    many.conditions = (0..33).map(|n| condition(&format!("check-{n}"))).collect();
    assert!(many.check().is_err());
    many.conditions.truncate(32);
    assert_eq!(many.check(), Ok(()));
    let mut badly_named = class();
    badly_named.conditions = vec![condition("Upper-case")];
    assert!(badly_named.check().is_err());
    let mut blank = class();
    blank.conditions = vec![EffectConditionV1 {
        id: "blank".to_string(),
        summary: String::new(),
    }];
    assert!(blank.check().is_err());
}

#[test]
fn class_preview_fields_are_distinct_and_camel_case() {
    let mut repeated = class();
    repeated.preview = vec!["targetRef".to_string(), "targetRef".to_string()];
    assert!(repeated.check().is_err());
    let mut kebab = class();
    kebab.preview = vec!["target-ref".to_string()];
    assert!(kebab.check().is_err());
}

#[test]
fn a_path_class_table_is_never_empty_and_patterns_are_rooted() {
    let mut empty: PathClassesV1 = serde_json::from_str(PATHS).expect("paths");
    empty.classes.clear();
    assert!(empty.check().is_err());
    let mut unrooted: PathClassesV1 = serde_json::from_str(PATHS).expect("paths");
    unrooted.classes[0].patterns = vec!["/absolute/elsewhere".to_string()];
    assert!(unrooted.check().is_err());
    let mut bare_slash: PathClassesV1 = serde_json::from_str(PATHS).expect("paths");
    bare_slash.classes[0].patterns = vec!["{workspace}/".to_string()];
    assert!(bare_slash.check().is_err());
    let mut repeated: PathClassesV1 = serde_json::from_str(PATHS).expect("paths");
    repeated.classes[0].patterns = vec!["{workspace}".to_string(), "{workspace}".to_string()];
    assert!(repeated.check().is_err());
}

#[test]
fn a_record_harness_and_conditions_follow_the_schema() {
    let mut record: EffectRecordV1 = serde_json::from_str(RECORD).expect("record");
    record.harness = "Harness".to_string();
    assert!(record.check().is_err());
    let mut repeated: EffectRecordV1 = serde_json::from_str(RECORD).expect("record");
    repeated.conditions_verified = vec!["same".to_string(), "same".to_string()];
    assert!(repeated.check().is_err());
}

#[test]
fn a_record_time_is_an_rfc_3339_date_time() {
    for good in [
        "2026-01-02T03:04:05Z",
        "2026-01-02T03:04:05.123456+00:00",
        "2016-12-31T23:59:60Z",
        "2016-12-31T18:59:60-05:00",
        "2017-01-01T05:29:60+05:30",
    ] {
        let mut record: EffectRecordV1 = serde_json::from_str(RECORD).expect("record");
        record.recorded_at = good.to_string();
        assert_eq!(record.check(), Ok(()), "{good}");
    }
    for bad in [
        "not-a-date",
        "2026-01-02",
        "2026-02-30T00:00:00Z",
        "2025-02-29T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-01-02T24:00:00Z",
        "2026-01-02T03:04:05",
        "2026-01-02T03:04:05.Z",
        "2026-01-02T03:04:05+24:00",
        "2026-01-02 03:04:05Z",
        "2024-02-29T23:59:60-05:30",
        "2026-01-02T12:00:60Z",
    ] {
        let mut record: EffectRecordV1 = serde_json::from_str(RECORD).expect("record");
        record.recorded_at = bad.to_string();
        assert!(record.check().is_err(), "{bad}");
    }
}

#[test]
fn policy_selectors_name_a_class_or_a_short_prefix() {
    for selector in [
        "unknown",
        "git.push",
        "git.push.force",
        "git.*",
        "git.push.*",
        "a.b.c.*",
        "unknown.*",
    ] {
        assert!(valid_selector(selector), "{selector} is a selector");
    }
    for selector in ["git", "a.b.c.d.*", "a.b.c.d.e", "Git.push", "git.*.x", "*"] {
        assert!(!valid_selector(selector), "{selector} is not a selector");
    }
    let mut policy: EffectPolicyV1 = serde_json::from_str(POLICY).expect("policy");
    policy.rules[0].classes = vec!["git".to_string()];
    assert!(policy.check().is_err());
    let mut empty: EffectPolicyV1 = serde_json::from_str(POLICY).expect("policy");
    empty.rules[0].classes.clear();
    assert!(empty.check().is_err());
}

#[test]
fn a_harness_profile_keeps_its_list_and_host_bounds() {
    let base: HarnessProfileV1 = serde_json::from_str(PROFILE).expect("profile");
    let mut no_platform = base.clone();
    no_platform.platforms.clear();
    assert!(no_platform.check().is_err());
    let mut bad_id = base.clone();
    bad_id.id = "tool.synthetic".to_string();
    assert!(bad_id.check().is_err());
    let mut bad_host = base.clone();
    bad_host.provider_hosts = vec!["localhost".to_string()];
    assert!(bad_host.check().is_err());
    let mut bad_location = base;
    bad_location.state_locations = vec!["{home}//double".to_string()];
    assert!(bad_location.check().is_err());
}

#[test]
fn a_harness_profile_keeps_its_host_ui_tool_bounds() {
    let base: HarnessProfileV1 = serde_json::from_str(PROFILE).expect("profile");
    assert!(base.check().is_ok());
    let mut none = base.clone();
    none.host_ui_tools.clear();
    assert!(none.check().is_ok());
    let mut empty = base.clone();
    empty.host_ui_tools[0].tools.clear();
    assert!(empty.check().is_err());
    let mut twice = base.clone();
    let first = twice.host_ui_tools[0].tools[0].clone();
    twice.host_ui_tools[0].tools.push(first);
    assert!(twice.check().is_err());
    let mut same_server = base.clone();
    let server = same_server.host_ui_tools[0].clone();
    same_server.host_ui_tools.push(server);
    assert!(same_server.check().is_err());
    for bad in ["Show_panel", "show-panel", "9panel", ""] {
        let mut named = base.clone();
        named.host_ui_tools[0].tools = vec![bad.to_string()];
        assert!(named.check().is_err(), "{bad}");
        let mut server = base.clone();
        server.host_ui_tools[0].server = bad.to_string();
        assert!(server.check().is_err(), "{bad}");
    }
    let mut many = base.clone();
    many.host_ui_tools[0].tools = (0..33).map(|n| format!("tool_{n}")).collect();
    assert!(many.check().is_err());
    let unknown = PROFILE.replace("\"source\": \"sdk\"", "\"source\": \"stdio\"");
    assert!(serde_json::from_str::<HarnessProfileV1>(&unknown).is_err());
}
