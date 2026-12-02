use super::super::super::evaluate_pre_tool_with_context;
use super::{adjustment, date_reads_file, epoch_seconds, zone_name};
use crate::CommandModelRequestV1;

fn action(command: &str) -> String {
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
    evaluate_pre_tool_with_context(&request, Some(root), Some(root))
        .map_or_else(|error| error, |decision| decision.minimum_action)
}

#[test]
fn options_that_only_pick_what_to_print_are_allowed() {
    for command in [
        "date -r 1795951429",
        "date -u -r 1795951429",
        "date -r 1795951429 -u",
        "date -u -r 1795951429 +%Y-%m-%dT%H:%M:%SZ",
        "date -r1795951429 +%F",
        "date -r 0x6b0c1a45",
        "date -r Cargo.toml",
        "date -r Cargo.toml +%s",
        "date -r src",
        "date --reference=Cargo.toml +%F",
        "date --reference Cargo.toml",
        "date -v-1d +%F",
        "date -v -1d +%F",
        "date -v+2H -v-30M",
        "date -v1m -vmon",
        "date -j -f %Y-%m-%d 2026-01-01 +%s",
        "date -j -f '%Y-%m-%d %H:%M' '2026-01-01 09:30' +%s",
        "date -ju -f %s 1795951429 +%F",
        "date -j 0101120026",
        "date -Iseconds",
        "date -u -Iminutes",
        "date -z Europe/Paris",
        "date -z UTC -Ins",
        "date -d yesterday +%F",
        "date -d '2026-01-01' +%s",
        "date --date='2 days ago' +%F",
        "date -d@1795951429",
        "date --iso-8601=seconds",
    ] {
        assert_eq!(action(command), "allow", "{command}");
    }
}

#[test]
fn setting_the_clock_or_reading_a_file_still_needs_review() {
    for command in [
        "date 0101120026",
        "date -f %Y-%m-%d 2026-01-01",
        "date -f timestamps.txt",
        "date -s tomorrow",
        "date --set=tomorrow",
        "date -j 0101 0202",
        "date -r .env",
        "date -r ~/.ssh/id_rsa",
        "date -r /etc/shadow",
        "date -r -x",
        "date -r",
        "date -v+1x",
        "date -v",
        "date -z /etc/passwd",
        "date -z :Europe/Paris",
        "date -z ../../tmp/zone",
        "date -d 'TZ=\"/tmp/zone\" now'",
        "date -d \"$(cat .env)\"",
        "date -d",
        "date -Ifoo",
        "date -x",
        "date -jx",
        "date +%s +%N",
        // Brace and glob words expand into arguments the proof never read.
        "date -d {x,--set=tomorrow}",
        "date -d {x,--file=.env}",
        "date -d {T..T}Z=/tmp/zone",
        "date {0101120026,-j}",
        "date -d now*",
        "date -d ~/when",
        "date +%s{,--set=tomorrow}",
    ] {
        assert_ne!(action(command), "allow", "{command}");
    }
}

fn action_without_context(command: &str) -> String {
    let request = CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    };
    evaluate_pre_tool_with_context(&request, None, None)
        .map_or_else(|error| error, |decision| decision.minimum_action)
}

#[test]
fn a_file_reference_takes_the_working_directory_proof() {
    // Printing a time reads nothing the working directory decides, but
    // `-r FILE` stats a path, so a step that moved somewhere unproven, or
    // to a protected folder, keeps the review.
    for command in [
        "cd \"$X\" && date -r Cargo.toml",
        "cd /etc && date -r passwd",
        "cd /etc && date --reference=shadow +%s",
    ] {
        assert_ne!(action(command), "allow", "{command}");
    }
    for command in ["date -u +%F", "date -r 1795951429"] {
        assert_eq!(action_without_context(command), "allow", "{command}");
    }
}

#[test]
fn file_references_are_told_apart_from_epoch_seconds() {
    let words = |text: &str| text.split(' ').map(str::to_owned).collect::<Vec<_>>();
    for text in [
        "-r Cargo.toml",
        "-rCargo.toml",
        "--reference=x",
        "--reference x",
        "-u -r src",
        "-r",
    ] {
        assert!(date_reads_file(&words(text)), "{text}");
    }
    for text in [
        "-r 1795951429",
        "-r0x1F",
        "-u +%F",
        "-d -r",
        "-v -1d",
        "+%s",
    ] {
        assert!(!date_reads_file(&words(text)), "{text}");
    }
}

#[test]
fn epoch_seconds_read_as_bsd_date_reads_them() {
    for value in ["0", "1795951429", "-86400", "0x6b0c1a45", "0X1F"] {
        assert!(epoch_seconds(value), "{value}");
    }
    for value in ["", "-", "0x", "abc", "12a", "0x1G", "1.5"] {
        assert!(!epoch_seconds(value), "{value}");
    }
}

#[test]
fn adjustments_and_zones_are_bounded() {
    for value in ["-1d", "+2H", "30M", "1", "mon", "wed", "january"] {
        assert!(adjustment(value), "{value}");
    }
    for value in ["", "-", "1dd", "1x", "ab", "1d2", "1234567890d"] {
        assert!(!adjustment(value), "{value}");
    }
    for value in ["UTC", "Europe/Paris", "Etc/GMT+5", "America/Port-au-Prince"] {
        assert!(zone_name(value), "{value}");
    }
    for value in ["", "/etc/passwd", ":UTC", "-UTC", "../x", "a/../b", "a b"] {
        assert!(!zone_name(value), "{value}");
    }
}
