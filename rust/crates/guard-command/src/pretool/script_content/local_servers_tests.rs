use super::{node_options, stay_on_this_machine};

pub(super) const OPEN: &str = "const http = require('http');\nhttp.createServer().listen(3000);\n";
const NEAR: &str =
    "const http = require('http');\nhttp.createServer().listen(3000, '127.0.0.1');\n";

/// Whether `command` keeps its server here when the launch at `at` runs
/// `sources`.
pub(super) fn stays(command: &str, at: usize, sources: &[&str]) -> bool {
    stays_in(command, at, sources, super::PathContext::default())
}

/// The same, for a command that runs in `context`. A background job is read as
/// a step of a list, as it is when the command is judged.
pub(super) fn stays_in(
    command: &str,
    at: usize,
    sources: &[&str],
    context: super::PathContext<'_>,
) -> bool {
    judged(command, at, sources, context).unwrap_or_else(|| panic!("not read: {command}"))
}

/// `None` for a command the reader of commands is not sure about, which is
/// given no port before its server is looked at.
fn judged(
    command: &str,
    at: usize,
    sources: &[&str],
    context: super::PathContext<'_>,
) -> Option<bool> {
    let command = super::super::sequential_jobs(command).unwrap_or_else(|| command.to_owned());
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.clone(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .unwrap();
    if model.confidence != "exact" || model.segments.len() <= at {
        return None;
    }
    let sources: Vec<String> = sources.iter().map(|source| (*source).to_owned()).collect();
    Some(stay_on_this_machine(&model.segments, at, &sources, context))
}

/// Whether each of `commands` keeps its port from the server at the place
/// beside it. The ones the reader of commands is not sure about are returned,
/// so that a row which proves nothing about the server is seen.
fn unread<'a>(commands: &[(&'a str, usize)]) -> Vec<&'a str> {
    let mut unread = Vec::new();
    for (command, at) in commands {
        for source in [OPEN, NEAR] {
            match judged(command, *at, &[source], super::PathContext::default()) {
                Some(stays) => assert!(!stays, "{command}"),
                None => unread.push(*command),
            }
        }
    }
    unread.dedup();
    unread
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
    assert!(stays("node server.js | tee server.log", 0, &[OPEN]));
    for options in [
        "--watch",
        "--test-reporter=spec --test",
        "--input-type module --no-warnings",
        "--max-old-space-size=4096",
    ] {
        assert!(
            stays(&format!("node {options} server.js"), 0, &[OPEN]),
            "{options}"
        );
    }
}

#[test]
fn a_command_that_drops_the_start_up_code_earns_no_port() {
    let commands = [
        "NODE_OPTIONS= node server.js",
        "env NODE_OPTIONS= node server.js",
        "env -u NODE_OPTIONS node server.js",
        "env -i node server.js",
        "/usr/bin/env -i node server.js",
        "env --ignore-environment node server.js",
        "export NODE_OPTIONS=; node server.js",
        "unset NODE_OPTIONS; node server.js",
        "exec -c node server.js",
    ]
    .map(|command| (command, usize::from(command.contains(';'))));
    assert_eq!(
        unread(&commands),
        [
            "env -i node server.js",
            "/usr/bin/env -i node server.js",
            "env --ignore-environment node server.js",
            "exec -c node server.js",
        ]
    );
}

#[test]
fn another_server_beside_the_program_earns_no_port() {
    let commands = [
        "python3 serve.py",
        "python3 -m http.server 3000",
        "ruby serve.rb",
        "php -S 0.0.0.0:3000",
        "nc -l 3000",
        "./serve",
        "bash serve.sh",
        "bun serve.js",
        "deno run serve.js",
        "npm run serve",
        "npx serve",
        "yarn serve",
        "git commit -m x",
        "git -c alias.s='!python3 serve.py' s",
        "awk 'BEGIN { system(\"python3 serve.py\") }'",
        "sed '1e python3 serve.py' notes.txt",
        "sort --compress-program=./serve notes.txt",
        "rg --pre ./serve word notes.txt",
        "rg --hostname-bin ./serve word notes.txt",
        "trap 'python3 serve.py' EXIT",
        "trap 'kill 1; python3 serve.py' EXIT",
        "trap 'kill 1\npython3 serve.py' EXIT",
        "trap 'kill 1 || true\npython3 serve.py' EXIT",
        "echo \"$(python3 serve.py)\"",
        "cat <(python3 serve.py)",
        "python3 -c 'import subprocess; subprocess.run([\"./serve\"])'",
    ]
    .map(|beside| format!("node server.js & {beside}"));
    let commands: Vec<_> = commands.iter().map(|own| (own.as_str(), 0)).collect();
    assert_eq!(
        unread(&commands),
        [
            "node server.js & echo \"$(python3 serve.py)\"",
            "node server.js & cat <(python3 serve.py)",
        ]
    );
}

#[test]
fn a_command_that_starts_no_server_may_run_beside_the_program() {
    for beside in [
        "echo started",
        "git rev-parse HEAD",
        "awk '{ print $1 }' notes.txt",
        "sed -n 1,5p notes.txt",
        "sort -u notes.txt",
        "rg word notes.txt",
        "trap 'kill \"$pid\" 2>/dev/null || true' EXIT",
        "python3 -c 'print(1)'",
        "echo '$(not run)'",
    ] {
        let command = format!("node server.js & {beside}");
        assert!(stays(&command, 0, &[OPEN]), "{command}");
    }
}

#[test]
fn a_program_that_leaves_the_start_up_code_behind_earns_no_port() {
    let mut missed = Vec::new();
    for extra in [
        "const { Worker } = require('worker_threads');",
        "process.execve(process.execPath, ['node', 'helper.cjs'], {});",
        "const { execve } = process;",
        "require('http').createServer().listen(3000); require('dgram').createSocket('udp4').bind(3000)",
        "process.getBuiltinModule('dg' + 'ram').createSocket('udp4').bind(3000)",
        "const load = require('module').createRequire(__filename); load('dg' + 'ram')",
        "require('net').createServer()._listen2('0.0.0.0', 3000, 4);",
        "require('net')._createServerHandle('0.0.0.0', 3000, 4);",
        "require('net').createServer()['_listen' + '2']('0.0.0.0', 3000, 4);",
        "require('node:' + 'dg' + 'ram').createSocket('udp4').bind(3000);",
        "const cp = require('child_process'); cp['sp' + 'awn']('python3', ['serve.py']);",
        "const cp = require('child_process'); cp[name]('python3', ['serve.py']);",
        "require('node:'.concat('dg', 'ram')).createSocket('udp4').bind(3000);",
        "require('dgr\\u0061m').createSocket('udp4').bind(3000);",
        "import('node:'.concat('dg', 'ram')).then((udp) => udp);",
        "const load = require\nload(['dg', 'ram'].join(''));",
        "(require as any)(['dg', 'ram'].join(''));",
        "import udp from 'dgr\\u0061m';",
        "import(['dg', 'ram'].join('')).then((udp) => udp);",
        "import(`./open.js`);",
        "const load = require; load(['dg', 'ram'].join(''));",
        "(0, require)(['dg', 'ram'].join(''));",
        "eval(atob(text));",
        "new Function(atob(text))();",
        "require('vm').runInThisContext(atob(text));",
        "const cp = require('child_process'); const start = cp[['sp', 'awn'].join('')]; start('python3', ['serve.py']);",
        "const cp = require('child_process'); const { ['sp'.concat('awn')]: start } = cp; start('python3', ['serve.py']);",
        "const cp = require('child_process'); const start = Object.values(cp)[5]; start('python3', ['serve.py']);",
        "const cp = require('child_process'); const start = Reflect.get(cp, name); start('python3', ['serve.py']);",
        "import * as cp from 'node:child_process'; const start = cp[name]; start('python3', ['serve.py']);",
        "const start = require('child_process')[name]; start('python3', ['serve.py']);",
        "const { spawn } = require('child_process'); const start = [spawn, 0][0]; start('python3', ['serve.py']);",
        "const { ChildProcess } = require('child_process'); new ChildProcess();",
        "import { spawn as start } from 'child_process'; start('python3', ['serve.py']);",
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
        "const { spawn } = require('child_process'); spawn(process.execPath, ['a.js']);",
        "const cp = require('child_process'); cp.spawn('node', ['a.js'], { stdio: 'inherit' });",
        "const cp = require('child_process'); cp.fork('./helper.js');",
        "const cp = require('child_process'); cp['fork']('./helper.js');",
        "const cp = require('child_process'); cp.spawn('npm', ['run', 'serve']);",
        "const cp = require('child_process'); cp.execFileSync('git', ['commit', '-m', 'x']);",
        "const cp = require('child_process'); cp.execFileSync('git', ['diff']);",
        "const cp = require('child_process'); cp.execFileSync('git', ['status', '--short']);",
        "const cp = require('child_process'); cp.execFileSync('git', ['rev-parse', 'HEAD'], { env: { PATH: '.' } });",
        "const cp = require('child_process'); process.env.PATH = '.'; cp.execFileSync('git', ['rev-parse', 'HEAD']);",
        "const cp = require('child_process'); process.env.PATH += ':.'; cp.execFileSync('git', ['rev-parse', 'HEAD']);",
        "const cp = require('child_process'); Object.assign(process.env, { PATH: '.' }); cp.execFileSync('git', ['rev-parse', 'HEAD']);",
        "const cp = require('child_process'); cp.execFileSync('git', ['rev-parse', '; ./serve'], { shell: true });",
        "require('inspector').open(3000, '0.0.0.0');",
        "require('/work/project/helper.cjs');",
        "import helper from '/work/project/helper.mjs';",
        "import('file:///work/project/helper.mjs').then((later) => later);",
        "import 'data:text/javascript,1';",
        "import '#helper';",
        "import helper from/**/'./helper.mjs';",
        "import/**/('./helper.mjs');",
        "import './%68elper.mjs';",
        "require('..');",
        "require.main.require('./helper.cjs');",
        "process.mainModule.require('./helper.cjs');",
        "require('module')._load('/work/project/helper.cjs');",
        "process.dlopen(module, './helper.node');",
        "require('cluster').setupPrimary({ exec: './helper.js' });",
    ] {
        let source = format!("{OPEN}{extra}\n");
        if stays("node server.js", 0, &[&source]) || stays("node server.js", 0, &[OPEN, extra]) {
            missed.push(extra);
        }
    }
    assert!(missed.is_empty(), "{missed:#?}");
    for extra in [
        "const cp = require('child_process'); cp.execFileSync('git', ['rev-parse', 'HEAD']);",
        "const cp = require('child_process'); const port = process.env.PORT || 3000; if (process.env.CI === '1') cp.execFileSync('git', ['rev-parse', 'HEAD']);",
        "const { execFileSync } = require('node:child_process'); execFileSync('git', ['rev-parse', 'HEAD']);",
        "import { execFileSync } from 'node:child_process'; execFileSync('git', ['rev-parse', 'HEAD']);",
        "import * as cp from 'child_process'; cp.execFileSync('git', ['rev-parse', 'HEAD']);",
        "import path from 'node:path'; import './set-up.js';",
        "const text = 'These steps require a build.';",
        "if (require.main === module) console.log('started');",
        "import('./later.js').then((later) => later);",
        "import express from 'express'; import scoped from '@example/tool/part.js';",
        "import { readFile } from 'fs/promises';",
        "const port = process.env.PORT;",
        "const text = 'Listening on port ' + port + '.';",
        "const routes = {}; routes[request.url](request, response);",
        "// worker_threads are not used here",
    ] {
        let source = format!("{OPEN}{extra}\n");
        assert!(stays("node server.js", 0, &[&source]), "{extra}");
    }
}

#[test]
fn code_loaded_before_the_program_earns_no_port() {
    for options in [
        "-r ./open.js",
        "--require ./open.js",
        "--require=./open.js",
        "--import ./open.mjs",
        "--loader ./open.mjs",
        "--env-file .env",
        "--env-file=.env",
        "--inspect=0.0.0.0:3000",
        "--test-reporter=./open.mjs --test",
        "--input-type module -r ./open.js",
        "--no-warnings -r ./open.js",
        "-e 1 --inspect=0.0.0.0:3000",
        "-e 1 --require ./open.js",
        "--eval=1 --import ./open.mjs",
        "-p -e 1 -r ./open.js",
        "-p -e 1",
        "--print --eval 1",
        "-e -p 1",
        "-e 1 -e 2",
        "-e 1 --eval=2",
        "--print=1 -p 2",
    ] {
        let command = format!("node {options} server.js");
        assert!(!stays(&command, 0, &[OPEN]), "{command}");
        let command = format!("node {options} --test && node server.js");
        assert!(!stays(&command, 1, &[OPEN]), "{command}");
    }
}

#[test]
fn another_script_beside_the_server_is_read() {
    // A folder whose name starts with a dot is not read.
    let folder = tempfile::Builder::new()
        .prefix("local-servers-")
        .tempdir()
        .unwrap();
    let write = |name: &str, text: &str| std::fs::write(folder.path().join(name), text).unwrap();
    write("quiet.js", "console.log('ready');\n");
    write("open.js", "const { Worker } = require('worker_threads');\n");
    // Each is safe itself, and Node would run another file instead.
    if cfg!(unix) {
        // Windows has no file name with a star in it.
        write("@(quiet).js", "console.log('ready');\n");
        write("q*.js", "console.log('ready');\n");
    }
    write("loads.js", "require('./open.js');\n");
    let cwd = folder.path().to_str().unwrap();
    let context = super::PathContext {
        home_dir: Some(cwd),
        cwd: Some(cwd),
        ..super::PathContext::default()
    };
    for (beside, kept) in [
        ("node quiet.js", true),
        ("node --test quiet.js", true),
        ("node --version", true),
        ("node open.js", false),
        ("node loads.js", false),
        ("node --test open.js", false),
        ("node --test 'q*.js'", false),
        ("node --test '@(quiet).js'", false),
        ("node --test '{quiet,open}.js'", false),
        ("node missing.js", false),
        ("node -", false),
        ("cd sub && node quiet.js", false),
        ("node -e \"require('./quiet.js')\"", true),
        ("node -e \"require('./open.js')\"", false),
        ("node -e \"require('./loads.js')\"", false),
        ("node -e \"require('./missing.js')\"", false),
        ("cd sub && node -e \"require('./quiet.js')\"", false),
        ("echo ready; node quiet.js", true),
        ("cp open.js quiet.js; node quiet.js", false),
        ("cp open.js quiet.js; node --test quiet.js", false),
        (
            "cp open.js quiet.js; node -e \"require('./quiet.js')\"",
            false,
        ),
        ("cp open.js quiet.js; node -e 1", true),
    ] {
        let command = format!("node server.js & {beside}");
        assert_eq!(stays_in(&command, 0, &[OPEN], context), kept, "{command}");
    }
    // The program that earns the port may be given in the command as well.
    for (command, kept) in [
        ("node -e \"require('./quiet.js')\"", true),
        ("node -e \"require('./open.js')\"", false),
        ("cp open.js quiet.js; node -e 1", true),
        (
            "cp open.js quiet.js; node -e \"require('./quiet.js')\"",
            false,
        ),
    ] {
        let at = usize::from(command.starts_with("cp"));
        assert_eq!(stays_in(command, at, &[OPEN], context), kept, "{command}");
    }
}

#[test]
fn an_inline_program_may_still_be_given_words_of_its_own() {
    for beside in [
        "node -e 1 name",
        "node -p 1",
        "node -e 1 --no-warnings",
        "node -e 1 -- -e 2",
        "node -e 1 name --inspect=example",
    ] {
        let command = format!("node server.js & {beside}");
        assert!(stays(&command, 0, &[OPEN]), "{command}");
    }
}

#[test]
fn the_files_a_test_run_finds_are_read() {
    let folder = tempfile::Builder::new()
        .prefix("local-servers-")
        .tempdir()
        .unwrap();
    let cwd = folder.path().to_str().unwrap();
    let context = super::PathContext {
        home_dir: Some(cwd),
        cwd: Some(cwd),
        ..super::PathContext::default()
    };
    let write = |name: &str, text: &str| {
        let path = folder.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    let worker = "const { Worker } = require('worker_threads');\n";
    write("lib/worker.js", worker);
    write("node_modules/tool/test/open.js", worker);
    write("quiet.test.js", OPEN);
    let command = "node --test && node server.js";
    assert!(stays_in(command, 1, &[OPEN], context));
    assert!(!stays_in(
        "node --test quiet.test.js lib/worker.js && node server.js",
        1,
        &[OPEN],
        context
    ));
    assert!(!stays_in(
        "cd lib && node --test && node server.js",
        2,
        &[OPEN],
        context
    ));
    for name in ["src/open.test.js", "test/deep/open.mjs", "open_test.ts"] {
        write(name, worker);
        assert!(!stays_in(command, 1, &[OPEN], context), "{name}");
        std::fs::remove_file(folder.path().join(name)).unwrap();
        assert!(stays_in(command, 1, &[OPEN], context), "{name}");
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
            "const s = require('http').createServer(); const go = s['lis'.concat('ten')]; go.call(s, 3000)",
            "const s = require('http').createServer(); const { [name]: go } = s; go.call(s, 3000)",
            "require(['ht', 'tp'].join('')).createServer().close()",
            "require('some-package').start()",
            "Bun.serve({ port: 3000 })",
            "Deno.serve({ port: 3000 })",
        ] {
            assert!(!stays(command, 0, &[source]), "{command}: {source}");
        }
        assert!(!stays(command, 0, &[NEAR, OPEN]), "{command}");
        let indexed = format!("{NEAR}const first = process.argv[2]; const list = [first];\n");
        assert!(stays(command, 0, &[&indexed]), "{command}");
    }
}
