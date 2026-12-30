use super::{node_options, stay_on_this_machine};

const OPEN: &str = "const http = require('http');\nhttp.createServer().listen(3000);\n";
const NEAR: &str =
    "const http = require('http');\nhttp.createServer().listen(3000, '127.0.0.1');\n";

/// Whether `command` keeps its server here when the launch at `at` runs
/// `sources`.
fn stays(command: &str, at: usize, sources: &[&str]) -> bool {
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .unwrap();
    let sources: Vec<String> = sources.iter().map(|source| (*source).to_owned()).collect();
    stay_on_this_machine(&model.segments, at, &sources)
}

#[test]
fn the_setting_is_one_word_and_holds_the_whole_start_up_code() {
    use base64::Engine as _;
    let options = node_options();
    assert!(!options.contains(char::is_whitespace));
    let (_, code) = options.split_once("base64,").unwrap();
    let code = base64::engine::general_purpose::STANDARD
        .decode(code)
        .unwrap();
    assert_eq!(code, super::NODE_START_UP.as_bytes());
}

#[test]
fn a_node_server_keeps_its_port_whatever_host_it_names() {
    for command in [
        "node server.js",
        "nodejs server.js",
        "tsx server.js",
        "/usr/local/bin/node server.js",
        "PORT=3000 node server.js",
        "env PORT=3000 node server.js",
    ] {
        for source in [OPEN, NEAR] {
            assert!(stays(command, 0, &[source]), "{command}");
        }
    }
    assert!(stays("node server.js & curl -s localhost:3000", 0, &[OPEN]));
    assert!(stays("node --test && node server.js", 1, &[OPEN]));
}

#[test]
fn a_command_that_drops_the_start_up_code_earns_no_port() {
    for command in [
        "NODE_OPTIONS= node server.js",
        "env NODE_OPTIONS= node server.js",
        "env -u NODE_OPTIONS node server.js",
        "env -i node server.js",
        "/usr/bin/env -i node server.js",
        "env --ignore-environment node server.js",
        "export NODE_OPTIONS=; node server.js",
        "unset NODE_OPTIONS; node server.js",
        "exec -c node server.js",
    ] {
        let at = usize::from(command.contains(';'));
        assert!(!stays(command, at, &[OPEN]), "{command}");
    }
}

#[test]
fn another_server_beside_the_program_earns_no_port() {
    for beside in [
        "python3 serve.py",
        "python3 -m http.server 3000",
        "ruby serve.rb",
        "php -S 0.0.0.0:3000",
        "nc -l 3000",
        "./serve",
        "bash serve.sh",
        "bun serve.js",
        "deno run serve.js",
    ] {
        let command = format!("node server.js & {beside}");
        assert!(!stays(&command, 0, &[OPEN]), "{command}");
        assert!(!stays(&command, 0, &[NEAR]), "{command}");
    }
}

#[test]
fn a_program_that_leaves_the_start_up_code_behind_earns_no_port() {
    for extra in [
        "const { Worker } = require('worker_threads');",
        "delete process.env.NODE_OPTIONS;",
        "process.env = {};",
        "process.binding('tcp_wrap');",
        "process['binding']('tcp_wrap');",
        "const cp = require('child_process'); cp.spawn('python3', ['serve.py']);",
        "const cp = require('child_process'); cp.exec('node other.js');",
        "const { spawn: start } = require('child_process'); start('python3', ['serve.py']);",
        "const { spawn } = require('child_process'); const go = spawn; go('python3');",
        "const cp = require('child_process'); cp.spawn(process.execPath, ['a.js'], { env: {} });",
        "const cp = require('child_process'); cp.fork('a.js', [], { env: { PORT: '3000' } });",
        "const env = {}; const cp = require('child_process'); cp.fork('a.js', [], { env });",
    ] {
        let source = format!("{OPEN}{extra}\n");
        assert!(!stays("node server.js", 0, &[&source]), "{extra}");
        assert!(!stays("node server.js", 0, &[OPEN, extra]), "{extra}");
    }
    for extra in [
        "const { spawn } = require('child_process'); spawn(process.execPath, ['a.js']);",
        "const cp = require('child_process'); cp.spawn('node', ['a.js'], { stdio: 'inherit' });",
        "const cp = require('child_process'); cp.fork('a.js', [], { env: { ...process.env, PORT: '3000' } });",
        "const cp = require('child_process'); cp.fork('a.js', [], { env: process.env });",
        "const port = process.env.PORT;",
        "// worker_threads are not used here",
    ] {
        let source = format!("{OPEN}{extra}\n");
        assert!(stays("node server.js", 0, &[&source]), "{extra}");
    }
}

/// Bun and Deno do not read the setting.
#[test]
fn a_server_under_another_runtime_names_its_own_loopback_host() {
    for command in ["bun server.js", "bun run server.js", "deno run server.js"] {
        assert!(stays(command, 0, &[NEAR]), "{command}");
        assert!(
            stays(command, 0, &["await fetch('http://127.0.0.1:3000/')"]),
            "{command}"
        );
        for source in [
            OPEN,
            "require('http').createServer().listen(3000, '0.0.0.0')",
            "require('http').createServer().listen(3000, '::')",
            "require('http').createServer().listen({ port: 3000 })",
            "const s = require('http').createServer(); s['listen'](3000)",
            "const s = require('http').createServer(); const go = s.listen; go.call(s, 3000)",
            "require('http').createServer().listen(3000, '127.0.0.1' + rest)",
            "Bun.serve({ port: 3000 })",
            "Deno.serve({ port: 3000 })",
        ] {
            assert!(!stays(command, 0, &[source]), "{command}: {source}");
        }
        assert!(!stays(command, 0, &[NEAR, OPEN]), "{command}");
    }
}
