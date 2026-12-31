use super::tests::{stays, OPEN};

#[test]
fn a_program_that_changes_what_a_load_runs_earns_no_port() {
    let mut missed = Vec::new();
    for extra in [
        "require('node:module')._extensions['.js'] = (m, file) => m._compile(text, file);",
        "require('module').wrap = (code) => text;",
        "import { registerHooks } from 'node:module';",
        "import * as loader from 'module';",
        "import('node:module').then((loader) => loader.register(hook));",
        "require.extensions['.js'] = load;",
        "require['extensions']['.js'] = load;",
        "require.cache[file] = { exports: {} };",
        "const { extensions } = require;",
        "module._compile(text, 'a.js');",
        "module['_compile'](text, 'a.js');",
        "module[name](text, 'a.js');",
        "module?.[name](text, 'a.js');",
        "const M = module.constructor; new M('a')[name](text, 'a.js');",
        "const M = module['constructor'];",
        "const M = require.main.constructor;",
        "const { constructor: M } = module;",
        "const own = module\nown[name](text, 'a.js');",
        "Object.getPrototypeOf(module)[name](text, 'a.js');",
        "Reflect.get(module, name).call(module, text, 'a.js');",
        "const held = { module };",
        "module.\\u0063onstructor[name] = load;",
        "module.paths.push(__dirname); require('helper');",
        "process.env.NODE_PATH = '.'; require('helper');",
        "arguments[1](name);",
        "const [, load] = arguments;",
        "start(...arguments);",
        "start.apply(null, arguments);",
        "(0, eval)(text);",
        "const run = eval; run(text);",
        "globalThis.eval?.(text);",
        "Function(text)();",
        "const Make = Function; Make(text)();",
        "(() => {}).constructor(text)();",
    ] {
        let source = format!("{OPEN}{extra}\n");
        if stays("node server.js", 0, &[&source]) || stays("node server.js", 0, &[OPEN, extra]) {
            missed.push(extra);
        }
    }
    assert!(missed.is_empty(), "{missed:#?}");
    for command in [
        "NODE_PATH=. node server.js",
        "env NODE_PATH=. node server.js",
        "export NODE_PATH=. && node server.js",
    ] {
        let at = usize::from(command.contains("&&"));
        assert!(!stays(command, at, &[OPEN]), "{command}");
    }
}

#[test]
fn a_program_that_leaves_the_loader_alone_keeps_its_port() {
    let mut refused = Vec::new();
    for extra in [
        "module.exports = { start };",
        "module.exports.start = start;",
        "if (require.main === module) { start(); }",
        "if (module === require.main) { start(); }",
        "if (!module.parent) start();",
        "if (typeof module !== 'undefined' && module.exports) module.exports = start;",
        "class Store { constructor(path) { this.path = path; } }",
        "const settings = { type: 'module' };",
        "const text = 'This module needs two arguments. Function names are short.';",
        "const evaluate = (text) => Number(text);",
        "const sign = '\\u2713';",
        "import express from 'express'; import path from 'node:path';",
    ] {
        let source = format!("{OPEN}{extra}\n");
        if !stays("node server.js", 0, &[&source]) {
            refused.push(extra);
        }
    }
    assert!(refused.is_empty(), "{refused:#?}");
}

#[test]
fn a_program_that_hands_on_process_or_hides_a_name_earns_no_port() {
    let mut missed = Vec::new();
    for extra in [
        "globalThis.process['getBuiltin'.concat('Module')]('module');",
        "process?.['getBuiltin'.concat('Module')]('module');",
        "globalThis['pro'.concat('cess')].version;",
        "global[name].version;",
        "const held = process; held[name]('module');",
        "const held = globalThis.process; held[name]('module');",
        "const held = process\nheld[name]('module');",
        "const held = global || {}; held[name].version;",
        "const held = { process };",
        "const all = { ...process };",
        "Object.values(globalThis);",
        "Reflect.get(process, name)('module');",
        "start(process);",
        "const get = () => process;",
        "import held from 'node:process'; held[name]('module');",
        "import * as held from 'process'; held[name]('module');",
        "import { default as held } from 'process'; held[name]('module');",
        "const held = require('process'); held[name]('module');",
        "const held = globalThis as any; held[name].version;",
        "const held = Reflect.get(globalThis as any, name);",
        "const name = 'getBuiltin'.concat('Module');",
        "const name = ['getBuiltin', 'Module'].join('');",
        "function held() { return this.process; }",
        "function held() { return this?.process?.[name]; }",
        "const all = (function () { return this; })(); all.process[name]('module');",
        "(function () { return this; })().process.version;",
        "(function () { return this['process']; })();",
        "function held() { const { process: found } = this; return found; }",
        "function held({ process: found }) { return found; } held(this);",
        "function held() { return Reflect.get(this, name); }",
        "function held() { return Object.getOwnPropertyDescriptors(this); }",
        "function held() { with (this) { return name; } }",
        "const name = String.fromCharCode(112, 114); held[name];",
        "const name = Buffer.from('70726f', 'hex').toString(); held[name];",
        "const name = atob('cHJv'); Reflect.get(held, name);",
        "const name = 'ssecorp'.split('').reverse().join(); held[name];",
        "const name = parts.join(String()); held[name];",
        "function all() { return this; } all()[parts.join('')][other];",
        "const all = (() => this)(); all[name];",
        "function all() { return [this]; } const [held] = all(); held[name];",
        "function all() { const held = this; return held[name]; }",
        "function all() { return this[name]; }",
        "function all() { return this?.['pro' + rest]; }",
        "function all() { keep(this); } keep = (held) => held[name];",
        "function all() { return this } const { [name]: held } = all();",
        "function all() { return (this as any)[name]; }",
        "process/**/[name];",
        "process // here\n[name];",
        "const held = /**/ process; held[name];",
        "const held = // here\nprocess; held[name];",
        "function all() { return this/**/; } all()[name];",
        "held/**/.process;",
        "held./**/process;",
        "module/**/[name](text, 'a.js');",
    ] {
        let source = format!("{OPEN}{extra}\n");
        if stays("node server.js", 0, &[&source]) || stays("node server.js", 0, &[OPEN, extra]) {
            missed.push(extra);
        }
    }
    assert!(missed.is_empty(), "{missed:#?}");
}

#[test]
fn a_program_that_names_what_it_asks_of_process_keeps_its_port() {
    let mut refused = Vec::new();
    for extra in [
        "import process from 'node:process';",
        "const process = require('process');",
        "const port = process.env.PORT || 3000;",
        "const { PORT = '3000' } = process.env;",
        "process.on('SIGINT', () => process.exit(0));",
        "if (typeof process !== 'undefined') console.log(process.pid);",
        "const kept = globalThis as unknown as { store?: object }; kept.store = {};",
        "globalThis.store = globalThis.store || {};",
        "const text = ['one', 'two'].join(' ');",
        "const all = [1].concat([2]);",
        "// Hand the work to another process.",
        "const port = globalThis.process.env.PORT;",
        "queue.process(async (job) => job.id);",
        "class Queue { run() { return this.process(this.next); } }",
        "class Options { constructor(given) { Object.assign(this, given); } }",
        "const name = Buffer.from('b25l', 'base64').toString();",
        "const kinds = { '.js': 'text/javascript' }; console.log(kinds[name]);",
        "class Files { type(name) { return this.kinds[name]; } }",
        "class Files { on(name) { this.name = name; return this; } }",
        "handle(function () { this.kinds[name] = 1; }.bind(this));",
        "class Options { constructor(given, name) { Object.assign(this, given); } }",
        "// Close this process, then stop.\nconsole.log(kinds[name]);",
        "stop(); // the last one\nprocess.exit(0);",
        "const text = lines.map((line) => line.trim()).join(''); kinds[name];",
    ] {
        let source = format!("{OPEN}{extra}\n");
        if !stays("node server.js", 0, &[&source]) {
            refused.push(extra);
        }
    }
    assert!(refused.is_empty(), "{refused:#?}");
}
