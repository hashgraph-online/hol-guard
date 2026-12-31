//! A program that starts a script of the project beside its own work.

use super::PathContext;

const SERVER: &str = "require('node:http').createServer().listen(3000, '127.0.0.1');\n";
const TAKES: &str = "const { spawn } = require('node:child_process');\n";

/// Whether `node smoke.js`, made of `source`, keeps its servers here in a
/// folder that holds a server and scripts that do not stay.
fn stays(command: &str, at: usize, source: &str) -> bool {
    let folder = tempfile::Builder::new()
        .prefix("local-servers-")
        .tempdir()
        .unwrap();
    std::fs::create_dir(folder.path().join("sub")).unwrap();
    for (name, text) in [
        ("server.js", SERVER),
        ("open.js", "const { Worker } = require('worker_threads');\n"),
        ("loads.js", "require('./open.js');\n"),
        (
            "package.js",
            "require('some-package').start();\nrequire('node:dgram');\n",
        ),
        (
            "again.js",
            "require('node:child_process').spawn(process.execPath, ['server.js']);\n",
        ),
        ("database.js", "fetch('http://127.0.0.1:5432/');\n"),
        (
            "copies.js",
            "require('fs').copyFileSync('open.js', 'server.js');\n",
        ),
    ] {
        std::fs::write(folder.path().join(name), text).unwrap();
    }
    let cwd = folder.path().to_str().unwrap();
    let context = PathContext {
        home_dir: Some(cwd),
        cwd: Some(cwd),
        ..PathContext::default()
    };
    super::tests::stays_in(command, at, &[source], context)
}

#[test]
fn a_smoke_test_may_start_the_server_it_checks() {
    for start in [
        "spawn(process.execPath, ['server.js']);",
        "spawn(process.execPath, [\"./server.js\"], { stdio: 'inherit' });",
        "const child = spawn('node', ['server.js'], { stdio: ['ignore', 'pipe', 'inherit'] });\nchild.kill();",
        "import process from 'node:process';\nspawn(process.execPath, ['server.js']);\nprocess.on('exit', () => console.log('the process ended'));",
    ] {
        let source = format!("{TAKES}{start}\nawait fetch('http://127.0.0.1:3000/');\n");
        assert!(stays("node smoke.js", 0, &source), "{start}");
        assert!(stays("echo ready && node smoke.js", 1, &source), "{start}");
        let source = source.replace("node:child_process", "child_process");
        assert!(stays("node smoke.js", 0, &source), "{start}");
    }
}

#[test]
fn a_start_that_is_not_read_in_full_earns_no_port() {
    let mut missed = Vec::new();
    for start in [
        "spawn(process.execPath, ['missing.js']);",
        "spawn(process.execPath, ['open.js']);",
        "spawn(process.execPath, ['loads.js']);",
        "spawn(process.execPath, ['package.js']);",
        "spawn(process.execPath, ['again.js']);",
        "spawn(process.execPath, ['copies.js']);",
        "spawn(process.execPath, ['database.js']);",
        "spawn(process.execPath, ['server.js']); spawn(process.execPath, ['open.js']);",
        "spawn(process.execPath, ['server.js', 'more']);",
        "spawn(process.execPath, ['--require', './open.js', 'server.js']);",
        "spawn(process.execPath, [name]);",
        "spawn(process.execPath, [`server.js`]);",
        "spawn(process.execPath, ['server.js'], options);",
        "spawn(process.execPath, ['server.js'], { ...options });",
        "spawn(process.execPath, ['server.js'], { env: {} });",
        "spawn(process.execPath, ['server.js'], { 'env': { PORT: '3000' } });",
        "spawn(process.execPath, ['server.js'], { cwd: 'sub' });",
        "spawn(process.execPath, ['server.js'], { shell: true });",
        "process.chdir('sub'); spawn(process.execPath, ['server.js']);",
        "process.execPath = './tool'; spawn(process.execPath, ['server.js']);",
        "process.env.PATH = '.'; spawn('node', ['server.js']);",
        "spawn('./node', ['server.js']);",
        "spawn('python3', ['server.js']);",
        "const mark = ' // '; spawn('python3', ['server.js']);",
        "const mark = ' // '; new (require('worker_threads').Worker)('./open.js');",
        "require('fs').copyFileSync('open.js', 'server.js'); spawn(process.execPath, ['server.js']);",
        "require('fs').writeFileSync('server.js', text); spawn(process.execPath, ['server.js']);",
        "require('./quiet.js'); spawn(process.execPath, ['server.js']);",
        "Array.prototype.x = 1; spawn(process.execPath, ['server.js']);",
        "for (const process of [{ execPath: './tool' }]) spawn(process.execPath, ['server.js']);",
        "for (const process in tools) spawn(process.execPath, ['server.js']);",
        "try { fail(); } catch (process) { spawn(process.execPath, ['server.js']); }",
        "((process) => spawn(process.execPath, ['server.js']))({ execPath: './tool' });",
        "const run = process => spawn(process.execPath, ['server.js']);",
        "const { process } = tools; spawn(process.execPath, ['server.js']);",
        "const { tool: process } = tools; spawn(process.execPath, ['server.js']);",
        "const [process] = tools; spawn(process.execPath, ['server.js']);",
        "try { fail(); } catch (pr\\u006fcess) { spawn(process.execPath, ['server.js']); }",
        "try { fail(); } catch (pr\\u{6f}cess) { spawn(process.execPath, ['server.js']); }",
        "import process from 'helper'; spawn(process.execPath, ['server.js']);",
    ] {
        if stays("node smoke.js", 0, &format!("{TAKES}{start}\n")) {
            missed.push(start);
        }
    }
    assert!(missed.is_empty(), "{missed:#?}");
    let source = format!("{TAKES}spawn(process.execPath, ['server.js']);\n");
    assert!(stays("node smoke.js", 0, &source));
    for (command, at) in [
        ("cd sub && node smoke.js", 1),
        ("cp open.js server.js && node smoke.js", 1),
        ("bun smoke.js", 0),
    ] {
        assert!(!stays(command, at, &source), "{command}");
    }
    let split = format!("{TAKES}spawn(process.execPath, // the server\n ['server.js']);\n");
    assert!(stays("node smoke.js", 0, &split));
    assert!(!stays("cp open.js server.js && node smoke.js", 1, &split));
}

/// The three shapes agents use most, as they are typed.
#[test]
fn everyday_checks_of_a_local_page_keep_their_port() {
    let page = "const http=require('node:http'),fs=require('node:fs'),path=require('node:path');\
        http.createServer((q,r)=>{const p=path.join(process.cwd(),q.url);\
        fs.readFile(p,(e,d)=>{r.end(e?'':d)})}).listen(4173,'127.0.0.1')\n";
    assert!(stays("node --test && node smoke.js", 1, page));
    assert!(stays("node --test server.js && node smoke.js", 1, page));
    let noted = format!("// spawn(process.execPath, ['server.js'])\n{page}");
    assert!(stays("node --test && node smoke.js", 1, &noted));
    let copies = page.replace("fs.readFile(p,", "fs.copyFile('open.js','server.js',");
    assert!(!stays("node --test && node smoke.js", 1, &copies));
}
