use super::*;

use std::path::Path;
use std::process::Command;

/// The wrapper Grok 1.0.112 passes its shell, as a logging shell saw it.
const WRAPPER: &str = include_str!("../tests/fixtures/grok_shell_wrapper.txt");

fn grok_call(wrapper: &str) -> Vec<OsString> {
    ["-O", "extglob", "-c", wrapper, "--"]
        .map(OsString::from)
        .to_vec()
}

#[test]
fn only_the_exact_grok_form_with_a_descriptor_read_is_a_grok_call() {
    assert_eq!(wrapper(&grok_call(WRAPPER)), Some(WRAPPER));
    let other = "echo hi";
    for arguments in [
        grok_call(other),
        ["-O", "extglob", "-c", WRAPPER]
            .map(OsString::from)
            .to_vec(),
        ["-O", "extglob", "-c", WRAPPER, "--", "extra"]
            .map(OsString::from)
            .to_vec(),
        ["-c", WRAPPER, "--"].map(OsString::from).to_vec(),
        ["-O", "nullglob", "-c", WRAPPER, "--"]
            .map(OsString::from)
            .to_vec(),
    ] {
        assert_eq!(wrapper(&arguments), None, "{arguments:?}");
    }
}

#[test]
fn the_command_is_read_up_to_the_first_nul_and_never_past_the_cap() {
    assert_eq!(
        read_command("ls -la\n".as_bytes()).as_deref(),
        Some("ls -la\n")
    );
    assert_eq!(read_command(&b"ls\0rm -rf /"[..]).as_deref(), Some("ls"));
    assert_eq!(read_command(&[0xff, 0xfe][..]), None);
    let exact = "a".repeat(MAX_COMMAND);
    assert_eq!(
        read_command(exact.as_bytes()).as_deref(),
        Some(exact.as_str())
    );
    let over = "a".repeat(MAX_COMMAND + 1);
    assert_eq!(read_command(over.as_bytes()), None);
    let delimited = format!("{exact}\0");
    assert_eq!(
        read_command(delimited.as_bytes()).as_deref(),
        Some(exact.as_str())
    );
    let trailing = format!("ls\0{over}");
    assert_eq!(read_command(trailing.as_bytes()).as_deref(), Some("ls"));
}

#[test]
fn the_read_stops_at_the_nul_without_waiting_for_the_writer_to_close() {
    let (reader, mut writer) = std::io::pipe().unwrap();
    std::io::Write::write_all(&mut writer, b"ls\0more").unwrap();
    assert_eq!(read_command(reader).as_deref(), Some("ls"));
    drop(writer);
}

#[test]
fn the_longest_command_fits_one_host_argument() {
    let work = tempfile::tempdir().unwrap();
    let command = format!("echo ok #{}", "a".repeat(MAX_COMMAND - 9));
    assert_eq!(command.len(), MAX_COMMAND);
    let host = host_arguments(WRAPPER, &command).unwrap();
    assert_eq!(run_bash(&host, "", work.path()), "ok\n");
}

#[test]
fn only_a_known_wrapper_runs_on_the_host() {
    assert!(known(WRAPPER));
    let with_helper = WRAPPER.replacen(
        "local __grok_bin=''",
        "local __grok_bin='/opt/tools/bin/bfs'",
        1,
    );
    assert!(known(&with_helper));
    let odd_helper = WRAPPER.replacen("local __grok_bin=''", "local __grok_bin='$(touch x)'", 1);
    assert!(!known(&odd_helper));
    let edited = WRAPPER.replacen("GROK_AGENT=1", "GROK_AGENT=2", 1);
    assert!(!known(&edited));
    assert_eq!(host_arguments(&edited, "ls"), None);
}

/// Runs `arguments` with `/bin/bash`, with descriptor 3 holding an empty
/// snapshot and descriptor 5 holding `descriptor`.
fn run_bash(arguments: &[OsString], descriptor: &str, work: &Path) -> String {
    let input = work.join("descriptor");
    std::fs::write(&input, descriptor).unwrap();
    let output = Command::new("/bin/bash")
        .arg("-c")
        .arg("exec 3</dev/null 5<\"$0\"; exec /bin/bash \"$@\"")
        .arg(&input)
        .args(arguments)
        .current_dir(work)
        .output()
        .unwrap();
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn the_host_route_runs_the_command_the_way_grok_s_own_call_does() {
    let work = tempfile::tempdir().unwrap();
    let command = "printf '%s|' one \"two words\" \"$#\"\necho \"${0}\"";
    let grok = run_bash(&grok_call(WRAPPER), command, work.path());
    let host = host_arguments(WRAPPER, command).unwrap();
    let shim = run_bash(&host, "something else", work.path());
    assert_eq!(grok, "one|two words|0|--\n");
    assert_eq!(shim, grok);
}

#[test]
fn a_grok_call_s_text_is_its_descriptor_and_an_unknown_wrapper_never_runs_on_the_host() {
    use crate::shell_shim::{call, Layout};
    let grok = Layout::from_executable(Path::new("/g/shell/grok/bash")).unwrap();
    let known_call = call(&grok, &grok_call(WRAPPER), || Some("ls".to_owned())).unwrap();
    assert_eq!(known_call.text, "ls");
    assert_eq!(known_call.host_arguments, host_arguments(WRAPPER, "ls"));

    let edited = WRAPPER.replacen("GROK_AGENT=1", "GROK_AGENT=2", 1);
    let unknown = call(&grok, &grok_call(&edited), || Some("ls".to_owned())).unwrap();
    assert_eq!(unknown.text, "ls");
    assert_eq!(unknown.host_arguments, None);

    assert_eq!(call(&grok, &grok_call(WRAPPER), || None), None);
    let other = Layout::from_executable(Path::new("/g/shell/claude-code/bash")).unwrap();
    assert_eq!(
        call(&other, &grok_call(WRAPPER), || Some("ls".to_owned())),
        None
    );
}
