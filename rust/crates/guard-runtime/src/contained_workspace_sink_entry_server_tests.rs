//! A server the box runs on macOS answers this machine only.
#![cfg(target_os = "macos")]

use super::*;

/// A server on every address, which writes down the address it was given.
const SERVER: &str = "const fs=require('fs'),http=require('http');const s=http.createServer();s.listen(4173,'0.0.0.0',()=>{fs.writeFileSync('at',s.address().address);s.close()})";

#[test]
fn a_server_on_every_address_gets_the_loopback_one() {
    let has_node = std::process::Command::new("node")
        .args(["--import=data:text/javascript,", "--eval", ""])
        .output()
        .is_ok_and(|output| output.status.success());
    let fixture = Fixture::new("entry-run-server", Some("omp"));
    if !has_node || !fixture.sandboxed() {
        return;
    }
    let ran = fixture.run(&format!("node -e \"{SERVER}\""));
    assert_eq!(ran, Ok(0));
    assert_eq!(fixture.written("at"), "127.0.0.1");

    // Without the start-up code it may not listen at all.
    std::fs::remove_file(fixture.workspace.join("at")).unwrap();
    for command in [
        format!("env -u NODE_OPTIONS node -e \"{SERVER}\""),
        format!("NODE_OPTIONS= node -e \"{SERVER}\""),
        format!("node -e \"require('worker_threads');{SERVER}\""),
    ] {
        assert_ne!(fixture.run(&command), Ok(0), "{command}");
        assert_eq!(fixture.written("at"), "", "{command}");
    }
}
