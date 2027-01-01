use super::writes::may_write_code;

fn writes(source: &str) -> bool {
    may_write_code(&[source.to_owned()])
}

#[test]
fn a_program_that_saves_data_writes_no_code() {
    let mut refused = Vec::new();
    for source in [
        "console.log('no file is written');",
        "const fs = require('fs');\nfs.readFileSync(name); fs.existsSync(name);",
        "const fs = require('node:fs');\nfs.writeFileSync('out/state.json', text);",
        "import fs from 'node:fs';\nfs.appendFileSync(`${dir}/run.log`, line);",
        "import * as fs from 'fs';\nfs.createWriteStream('run.log', { flags: 'a' });",
        "import { writeFile, readFile } from 'fs/promises';\nawait writeFile('notes/a.md', text);",
        "const { promises: fs } = require('fs');\nawait fs.writeFile('a.txt', text);",
        "const fs = require('fs').promises;\nawait fs.unlink('a.txt');",
        "const fs = require('fs'), path = require('path');\nfs.rmSync(path.join(__dirname, 'a.db'));",
        "const http = require('http'), fs = require('fs');\nfs.readFile(name, done);",
        "const a=require('http'),fs=require('node:fs'),b=require('path');fs.writeFileSync('a.txt', text);",
        "require('fs').writeFileSync('a.csv', rows);",
        "const fs = require('fs'), fsp = require('fs/promises');\nfsp.writeFile('a.csv', rows);",
        "const fs = require('fs'), fsp = fs.promises, http = require('http');\nfsp.unlink('a.csv');",
        "const fs = require('fs');\nawait fs.promises.writeFile('a.csv', rows);",
        "const fs = require('fs');\nconst FILE = path.join(process.cwd(), 'todos.json');\n\
         if (fs.existsSync(FILE)) { fs.readFileSync(FILE); }\nfs.writeFileSync(FILE, text);",
        // These are no calls of the file module.
        "const fs = require('fs');\ndb.open(); router.link('/'); page('open the link');",
        "const fs = require('fs');\nhandlers[name](request);",
    ] {
        if writes(source) {
            refused.push(source);
        }
    }
    assert!(refused.is_empty(), "{refused:#?}");
}

#[test]
fn a_program_that_may_replace_code_is_seen() {
    let mut missed = Vec::new();
    for rest in [
        "fs.writeFileSync('helper.js', text);",
        "fs.writeFileSync(target, text);",
        "fs.writeFileSync('helper' + '.js', text);",
        "fs.writeFileSync(`helper.${kind}`, text);",
        "fs.writeFileSync(`${name}`, text);",
        "fs.writeFileSync('package.json', text);",
        "fs.writeFileSync('a.txt' && 'helper.js', text);",
        "fs.writeFileSync(path.join(dir, 'helper.js'), text);",
        "fs.writeFileSync(path.join('a.txt', name), text);",
        "fs?.writeFileSync?.('helper.js', text);",
        "fs.promises.writeFile('helper.js', text);",
        "fs.appendFileSync('helper.js', text);",
        "fs.copyFileSync('open.txt', 'helper.js');",
        "fs.cpSync('a.txt', 'b.txt');",
        "fs.renameSync('open.txt', 'helper.js');",
        "fs.linkSync('open.txt', 'helper.js');",
        "fs.symlinkSync('open.txt', 'helper.js');",
        "fs.unlinkSync('helper.js');",
        "fs.openSync('helper.js', 'w');",
        "fs.createWriteStream('helper.js');",
        "new fs.WriteStream('a.txt');",
        "fs.writeFileSync.call(fs, 'helper.js', text);",
        "const save = fs.writeFileSync; save('helper.js', text);",
        "fs['writeFileSync']('helper.js', text);",
        "fs[name]('helper.js', text);",
        "const other = fs; other[name]('helper.js', text);",
        "const { cpSync: copy } = fs; copy('a.txt', 'helper.js');",
        "const { cpSync } = fs; const copy = cpSync; copy('a.txt', 'helper.js');",
        "const inner = fs.promises; inner[name]('helper.js', text);",
        "fs.valueOf()[name]('helper.js', text);",
        "fs.write\\u0046ileSync('helper.js', text);",
        "module.exports = { fs };",
        "module.exports = { save: fs.writeFileSync };",
        "Reflect.get(fs, name)('helper.js', text);",
        "import('fs').then((files) => files[name]('helper.js', text));",
        "const files = require('fs'); files[name]('helper.js', text);",
        "const files = require('fs-extra'); files.outputFile('helper.js', text);",
        "const FILE = 'a.js'; fs.writeFileSync(FILE, text);",
        "let FILE = 'a.txt'; FILE = 'helper.js'; fs.writeFileSync(FILE, text);",
        "const FILE = 'a.txt'; function save(FILE) { fs.writeFileSync(FILE, text); }",
        "const FILE = 'a.txt'; const o = { open(FILE) { fs.writeFileSync(FILE, text); } };",
        "const FILE = 'a.txt'; { const FILE = 'helper.js'; fs.writeFileSync(FILE, text); }",
        "const join = () => 'helper.js'; fs.writeFileSync(join(dir, 'a.txt'), text);",
    ] {
        let source = format!("const fs = require('fs');\nconst path = require('path');\n{rest}\n");
        if !writes(&source) {
            missed.push(rest);
        }
    }
    assert!(missed.is_empty(), "{missed:#?}");
    for source in [
        "const a = require('a'), fs = require('fs'); fs.copyFileSync('a.txt', 'helper.js');",
        "const a = require('a'), files = require('fs'); files[name]('helper.js', text);",
        "const a = require('a'), fs = require('fs'), go = fs; go[name]('helper.js', text);",
        "const a = require('a'), { cpSync: copy } = require('fs'); copy('a.txt', 'helper.js');",
        "const a = require('a'), save = require('fs').writeFileSync; save('helper.js', text);",
        "function run(a, fs = require('fs')) { fs.copyFileSync('a.txt', 'helper.js'); }",
        "const run = (a, io) => io.copyFileSync('a.txt', 'helper.js');\nlet fs;\nrun(0, fs = require('fs'), 0);",
        "const a = 1; run(0, fs = require('fs'), 0); function run(a, io) { io.copyFileSync('a.txt', 'helper.js'); }",
        "const fs = require('fs');\nrun(0, fs = require('fs'), 0); function run(a, io) { io.copyFileSync('a.txt', 'helper.js'); }",
        "run('const a', fs = require('fs'), 0); function run(a, io) { io.copyFileSync('a.txt', 'helper.js'); }",
        "const all = [0, fs = require('fs'), 0]; all[1].copyFileSync('a.txt', 'helper.js');",
    ] {
        assert!(writes(source), "{source}");
    }
    assert!(writes("export { cp } from 'fs';"));
    assert!(writes(
        "import { writeFile as save } from 'fs';\nsave('helper.js', text);"
    ));
}

/// Judges `command` in a folder that holds a server, `server` as its text,
/// and the files a command may name beside it.
fn stays(command: &str, at: usize, server: &[&str]) -> bool {
    let folder = tempfile::Builder::new()
        .prefix("local-servers-")
        .tempdir()
        .unwrap();
    for (name, text) in [
        ("quiet.js", "console.log('ready');\n"),
        ("loads.js", "require('./quiet.js');\n"),
        ("data.log", "console.log('ready');\n"),
        ("loads-data.js", "require('./data.log');\n"),
        (
            "swaps.js",
            "const fs = require('fs');\nfs.copyFileSync('open.txt', './quiet.js');\nrequire('./quiet.js');\n",
        ),
        (
            "copies.js",
            "const fs = require('fs');\nfs.copyFileSync('open.txt', 'quiet.js');\n",
        ),
        (
            "saves.js",
            "const fs = require('fs');\nfs.writeFileSync('run.log', 'ready');\nrequire('./quiet.js');\n",
        ),
    ] {
        std::fs::write(folder.path().join(name), text).unwrap();
    }
    let cwd = folder.path().to_str().unwrap();
    let context = super::PathContext {
        home_dir: Some(cwd),
        cwd: Some(cwd),
        ..super::PathContext::default()
    };
    super::tests::stays_in(command, at, server, context)
}

#[test]
fn a_program_that_replaces_a_module_read_before_earns_no_port() {
    const OPEN: &str = "require('http').createServer().listen(3000);\n";
    const COPIES: &str = "require('http').createServer().listen(3000);\n\
        const fs = require('fs');\nfs.copyFileSync('open.txt', 'quiet.js');\n";
    const SAVES: &str = "require('http').createServer().listen(3000);\n\
        const fs = require('fs');\nfs.appendFileSync('run.log', 'ready');\n";
    for (command, server, kept) in [
        ("node server.js", &[COPIES][..], true),
        ("node server.js", &[COPIES, "console.log(1);"], false),
        ("node server.js", &[SAVES, "console.log(1);"], true),
        ("node server.js & node quiet.js", &[OPEN], true),
        ("node server.js & node quiet.js", &[SAVES], true),
        ("node server.js & node quiet.js", &[COPIES], false),
        ("node server.js & node loads.js", &[COPIES], false),
        ("node server.js & node --test quiet.js", &[COPIES], false),
        (
            "node server.js & node -e \"require('./quiet.js')\"",
            &[COPIES],
            false,
        ),
        ("node server.js & node -e 1", &[COPIES], true),
        ("node server.js & node saves.js", &[OPEN], true),
        ("node server.js & node swaps.js", &[OPEN], false),
        ("node server.js & node data.log", &[OPEN], false),
        ("node server.js & node loads-data.js", &[OPEN], false),
        ("node server.js & node --test copies.js", &[OPEN], true),
        (
            "node server.js & node --test copies.js quiet.js",
            &[OPEN],
            false,
        ),
        (
            "node server.js & node --test saves.js quiet.js",
            &[OPEN],
            true,
        ),
    ] {
        assert_eq!(stays(command, 0, server), kept, "{command} {server:?}");
    }
}
