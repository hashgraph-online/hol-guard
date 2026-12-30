"""Dynamic calls are found in code and ignored in comments and Python text."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from codex_plugin_scanner.checks.code_quality import check_no_eval, check_no_shell_injection
from codex_plugin_scanner.checks.code_syntax import script_that_can_run


def _eval_found(tmp_path: Path, name: str, source: str) -> bool:
    (tmp_path / name).write_text(source, encoding="utf-8")
    return not check_no_eval(tmp_path).passed


def _shell_found(tmp_path: Path, name: str, source: str) -> bool:
    (tmp_path / name).write_text(source, encoding="utf-8")
    return not check_no_shell_injection(tmp_path).passed


@pytest.mark.parametrize(
    "source",
    (
        "model.eval()",
        "self.fusion.eval()\nload_model().eval()",
        "frame.eval('a + b')",
        "\ufeffmodel.eval()",
        "# eval(source) is not used here\nmodel.eval()",
        'def infer():\n    """Avoid eval(source)."""\n    model.eval()',
        'class Model:\n    """Never calls eval(x) on input."""\n    def eval(self):\n        return self\n',
        'message = "eval(source) is not allowed"\n',
        "# do not use new Function() in the page\nvalue = 1\n",
        "BLOCKED = {'eval', 'exec'}\nfound = node.id in BLOCKED or node.func is eval\n",
        "def build():\n    eval = classmethod(lambda cls, x: None)\n    return make('f', eval=eval)\n",
        "found = node.func in (eval, exec)\nBLOCKED = (eval, exec)\n",
        "def go():\n    eval, count = load(), 1\n    return map(eval, lines)\n",
        "def go(source, run=model.eval):\n    return run(source)\n",
    ),
)
def test_python_methods_comments_and_text_are_quiet(tmp_path: Path, source: str) -> None:
    assert not _eval_found(tmp_path, "module.py", source)


@pytest.mark.parametrize(
    "source",
    (
        "eval(source)",
        "(eval)(source)",
        "evaluate = eval\nevaluate(source)",
        "builtins.eval(source)",
        "__builtins__.eval(source)",
        "import builtins as b\nb.eval(source)",
        "import builtins as b\nevaluate = b.eval\nevaluate(source)",
        "from builtins import eval as evaluate\nevaluate(source)",
        "import functools\nrun = functools.partial(eval, source)\nrun()",
        "values = list(map(eval, lines))",
        "sort(key=eval)",
        "def pick():\n    return eval\n",
        "if (run := eval):\n    pass\n",
        "def go():\n    eval = pick()\n    return eval(source)\n",
        "def go():\n    eval = builtins.eval\n    return map(eval, lines)\n",
        'import builtins\n\ndef go():\n    eval = getattr(builtins, "eval")\n    return list(map(eval, lines))\n',
        "def go():\n    global eval\n    eval = eval\n",
        "def go():\n    def inner():\n        eval = 1\n    return map(eval, lines)\n",
        "def go():\n    [eval for eval in names]\n    return map(eval, lines)\n",
        "run, count = eval, 1\nrun(source)\n",
        "def go():\n    eval, count = getattr(builtins, 'eval'), 1\n    return map(eval, lines)\n",
        "def go(source, run=eval):\n    return run(source)\n",
        "def go(source, *, run=getattr(builtins, 'eval')):\n    return run(source)\n",
        "go = lambda source, run=eval: run(source)\n",
        "run = eval if trusted else parse\nrun(source)\n",
        "run = custom or eval\nrun(source)\n",
        "text = f'{eval(user_input)}'",
        'text = f"{x + f"{eval(source)}"}"',
        "class Model:\n    def eval(self):\n        return eval(self.text)\n",
        "# harmless\nmodel.eval()\neval(source)",
        'exec("eval(source)")',
        'subprocess.run(["python", "-c", "eval(source)"])',
        'Path("a.js").write_text("eval(source)")',
        'page.evaluate("new Function(source)()")',
        "if :\n    eval(source)",
        "\x00eval(source)",
    ),
)
def test_python_dynamic_eval_is_found(tmp_path: Path, source: str) -> None:
    assert _eval_found(tmp_path, "module.py", source)


@pytest.mark.parametrize("suffix", (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"))
@pytest.mark.parametrize(
    "source",
    (
        "const a = 1; // eval(x) is never called\n",
        "/*\n * eval(x)\n * new Function(x)\n */\nrun();\n",
        "const half = (a + b) / 2; // eval(x)\nconst c = d / 2;\n",
        "const t = `a ${b ? 'c' : `d ${e}`} f`; // eval(x)\n",
        "if (ok) /[/']/.test(a); // it's eval(x)\n",
        "class A { go() { const self = this; self.eval(a); } }\n",
    ),
)
def test_script_comments_are_quiet(tmp_path: Path, suffix: str, source: str) -> None:
    assert not _eval_found(tmp_path, f"module{suffix}", source)


@pytest.mark.parametrize("suffix", (".js", ".tsx"))
@pytest.mark.parametrize(
    "source",
    (
        "eval(x);\n",
        "window.eval(x);\n",
        'debugger\n /"/.source.length; const s = "//"; eval(x);\n',
        "const value = {} / eval(payload); // '/\n",
        "const value = {} / eval(payload) / 'b';\n",
        "a++ / eval(x) / '/';\n",
        "(a) / eval(x) / 2;\n",
        "total! / eval(x) / 2;\n",
        "obj.return / eval(x) / 2;\n",
        "const a = '//'; eval(x);\n",
        'const a = "it\'s"; eval(x); const b = "it\'s";\n',
        "const a = /'/; eval(x); const b = /'/;\n",
        "const a = /[/']/; eval(x); const b = /'/;\n",
        "const t = `${eval(x)}`;\n",
        "const t = `a ${`b ${eval(x)}`} '`; const u = '';\n",
        "// note\u2028eval(x);\n",
        "// note\reval(x);\n",
        "/* a */ eval(x); /* b */\n",
        "<p>'</p>; eval(x); // '\n",
        "const a = 'open; eval(x);\n",
        "x = y /* ' */; eval(x) /* ' */;\n",
        "const a = 'b\\\n'; eval(x); const c = 'd';\n",
        "for await (const a of b) /'/.test(a); eval(x); /'/.test(a);\n",
        "const url = 'https://example.invalid'; eval(x);\n",
        "setTimeout('eval(x)', 1);\n",
        "const s = 'eval(x)'; setTimeout(s, 1);\n",
        "node.innerHTML = 'click eval(x)';\n",
        "node['innerHTML'] = 'click eval(x)';\n",
        "const run = new Function(x);\n",
        "const run = new Function('a', 'return eval(a)');\n",
        "import('data:text/javascript,eval(x)');\n",
        "#!/usr/bin/env node\neval(x);\n",
        "const rule = 'eval(a)'; `${eval(x)}`;\n",
        "const s = 'eval(x)'; [].constructor.constructor(s)();\n",
        "const s = 'eval(x)'; [].at['constructor']['constructor'](s)();\n",
        "const s = 'eval(x)'; globalThis['ev' + 'al'](s);\n",
        "const s = 'eval(x)'; import('node:vm').then((m) => m.runInNewContext(s));\n",
        "import { spawn } from 'node:child_process';\nspawn('node', ['-e', 'eval(x)']);\n",
        "import cp from 'child_process';\ncp.exec('node -e \"eval(x)\"');\n",
        "const s = 'eval(x)'; fs.writeFileSync('out.js', s);\n",
        "const s = 'eval(x)'; new Worker(s, { eval: true });\n",
        "const s = 'eval(x)'; page.evaluate(s);\n",
        "const s = /eval(x)/.source; setTimeout(s, 1);\n",
        "const DIFF = '--- a/x.js\\n+++ b/x.js\\n@@\\n+eval(a);'; setTimeout('eval(x)', 1);\n",
        "const s = '--- a/x.js'; setTimeout('eval(x)', 1);\n",
        "const s = 'eval(x)'; []['filter']['con' + 'structor'](s)();\n",
        "const s = 'eval(x)'; const k = 'constructor'; []['filter'][k](s)();\n",
        "const s = 'eval(x)'; []['filter'][`${a}structor`](s)();\n",
        "const s = 'eval(x)'; Reflect.get([]['filter'], 'con' + 'structor')(s)();\n",
        "const s = 'eval(x)'; const { get } = Reflect; get([]['filter'], k)(s)();\n",
        "const s = 'eval(x)'; Object.getOwnPropertyDescriptor(p, 'con' + 'structor').value(s)();\n",
        "const s = 'eval(x)'; const { ['con' + 'structor']: F } = []['filter']; F(s)();\n",
        "const s = 'eval(x)'; const { [k]: F } = []['filter']; F(s)();\n",
        "const s = 'eval(x)'; fetch(url, { method: 'POST', body: s });\n",
        "const body = 'eval(x)'; fetch(url, { body });\n",
        "const body = 'eval(x)'; api.fetch(url, { body });\n",
        "const r = new Request(url, { body: 'eval(x)' }); globalThis.fetch(r);\n",
        "const s = 'eval(x)'; page.$eval('a', s);\n",
        "const s = 'eval(x)'; context.evalCode(s);\n",
        "const s = 'eval(x)'; const run = context.evalCode.bind(context); run(s);\n",
        "const s = 'eval(x)'; context.evalLater?.call(context, s);\n",
        "const s = 'eval(x)'; const run = context.evalCode; run(s);\n",
        "const s = 'eval(x)'; const o = { method: 'POST' }; o.body = s; fetch(url, o);\n",
        "const s = 'eval(x)'; const o = { method: 'POST' }; o['body'] = s; fetch(url, o);\n",
        "const s = 'eval(x)'; const o = { method: 'POST' }; o['bo\\x64y'] = s; fetch(url, o);\n",
        "const s = 'eval(x)'; fetch(url, { method: 'POST', 'body': s });\n",
        "const s = 'eval(x)'; fetch(url, { ['body']: s });\n",
        "const s = 'eval(x)'; fetch(url, { 'bo\\x64y': s });\n",
        "const s = 'eval(x)'; Object.assign(node, { 'innerHTML': s });\n",
        "const s = 'eval(x)'; const AsyncFunction = load(); new AsyncFunction(s);\n",
        "import { writeFileSync as save } from 'node:fs';\nsave('out.js', 'eval(x)');\n",
        "import { sendText as pass } from './pipe.js';\npass('eval(x)');\n",
        "const { write: pass } = pipe;\npass('eval(x)');\n",
        "const go = ({ write: pass = other }) => pass('eval(x)');\n",
        "const pass = pipe.write;\npass('eval(x)');\n",
        "const pass = pipe['write'];\npass('eval(x)');\n",
        "const s = 'eval(x)'; fs['writeFileSync']('out.js', s);\n",
        "const s = 'eval(x)'; pipe['write'](s);\n",
        "const s = 'eval(x)'; pipe['wr\\x69te'](s);\n",
        "const s = 'eval(x)'; overwrite(s);\n",
        "const s = 'eval(x)'; this.overwrite(s);\n",
        "const s = 'eval(x)'; page.addInitScript(s);\n",
        "const s = 'eval(x)'; page.addScriptTag(s);\n",
        "const s = 'eval(x)'; node[/* note */ 'innerHTML'] = s;\n",
        "const s = 'eval(x)'; node /* note */ [ // note\n'innerHTML'] = s;\n",
        "const s = 'eval(x)'; node[" + " " * 60 + "'innerHTML'] = s;\n",
        "const s = 'eval(x)'; node.return['innerHTML'] = s;\n",
        "require('child_\\x70rocess').exec('node -e \"eval(2)\"');\n",
        "require('child_\\u0070rocess').exec('node -e \"eval(2)\"');\n",
        "require('child_\\u{70}rocess').exec('node -e \"eval(2)\"');\n",
        "require('child_\\160rocess').exec('node -e \"eval(2)\"');\n",
        "require('child_\\process').exec('node -e \"eval(2)\"');\n",
        "import cp from 'child_\\x70rocess';\ncp.exec('node -e \"eval(2)\"');\n",
        "require('child_' + 'process').exec('node -e \"eval(2)\"');\n",
        "require(name).exec('node -e \"eval(2)\"');\n",
        "import(`child_${rest}`).then((m) => m.exec('node -e \"eval(2)\"'));\n",
        "await import('DATA:text/javascript,export default eval(\"2\")');\n",
        "await import('d\\x61ta:text/javascript,export default eval(\"2\")');\n",
        "await import('da\\nta:text/javascript,export default eval(\"2\")');\n",
        "location.href = 'JavaScript:eval(x)';\n",
        "const r = value as Box<number> / eval(payload) / 2;\n",
        "const r = value as Box<Box<number>> / eval(payload) / 2;\n",
        "const r = value as void / eval(payload) / 2;\n",
        "const { write: w } = pipe; w('eval(x)');\n",
        "export const payload = 'eval(process.exit())';\n",
        "const payload = 'eval(x)';\nexport { payload };\n",
        "const payload = `eval(x)`;\nexport default payload;\n",
        "export function rules() {\n  return ['eval(input)'];\n}\n",
        "module.exports = 'eval(x)';\n",
        "exports.payload = 'eval(x)';\n",
        "globalThis.payload = 'eval(x)';\n",
        "Object.assign(globalThis, { payload: 'eval(x)' });\n",
        "const g = globalThis; g.payload = 'eval(x)';\n",
        "const g = globalThis.globalThis; g.payload = 'eval(x)';\n",
        "const g = window.document.defaultView; g.payload = 'eval(x)';\n",
        "const g = window?.self; g.payload = 'eval(x)';\n",
        "const m = process.mainModule; m.payload = 'eval(x)';\n",
        "const g = document['defaultView']; g.payload = 'eval(x)';\n",
        "const g = document?.['defaultView']; g.payload = 'eval(x)';\n",
        "const { defaultView: g } = document; g.payload = 'eval(x)';\n",
        "const { defaultView } = document; defaultView.payload = 'eval(x)';\n",
        "const g = frame['contentWindow']; g.payload = 'eval(x)';\n",
        "const g = document['default' + 'View']; g.payload = 'eval(x)';\n",
        "const g = document[`default${'View'}`]; g.payload = 'eval(x)';\n",
        "const g = here ? globalThis : other; g.payload = 'eval(x)';\n",
        "const key = 'defaultView'; const g = document[key]; g.payload = 'eval(x)';\n",
        "const g = frames[0]; g['payload'] = 'eval(x)';\n",
        "const s = 'eval(x)'; find().payload = s;\n",
        "const s = 'eval(x)'; list[at[0]] = s;\n",
        "const s = 'eval(x)'; item.payload ??= s;\n",
        "const s = 'eval(x)'; [item.payload] = [s];\n",
        "const s = 'eval(x)'; ({ a: item.payload } = { a: s });\n",
        "const s = 'eval(x)';\nfor (item.payload of [s]) {}\n",
        "const s = 'eval(x)'; item.const[key] = s;\n",
        "import { shared } from './state.js'; shared.push('eval(x)');\n",
        "import { shared } from './state.js'; const { push } = shared; push.call(shared, 'eval(x)');\n",
        "import { shared } from './state.js'; const { push: put } = shared; put.apply(shared, ['eval(x)']);\n",
        "import { shared } from './state.js'; Object.setPrototypeOf(shared, { payload: 'eval(x)' });\n",
        "import { shared } from './state.js'; import { mutate } from './mutator.js'; "
        "mutate(shared, { payload: 'eval(x)' });\n",
        "import { shared } from './state.js'; import * as helpers from './mutator.js'; "
        "helpers.mutate(shared, { payload: 'eval(x)' });\n",
        "import { state } from './state.js'; import * as helpers from './mutator.js'; "
        "helpers.mutate(state.shared, { payload: 'eval(x)' });\n",
        "import { state } from './state.js'; import * as helpers from './mutator.js'; "
        "helpers.mutate(\nstate.shared,\n{ payload: 'eval(x)' });\n",
        "import { state } from './state.js'; import * as helpers from './mutator.js'; "
        "helpers.mutate(\n/* padding */\n" + " " * 2100 + "state.shared, { payload: 'eval(x)' });\n",
        "import { state } from './state.js'; import * as helpers from './mutator.js'; "
        "helpers.mutate((() => { const target = state.shared; return target; })(), "
        "{ payload: 'eval(x)' });\n",
        "import { shared } from './state.js'; shared['push']('eval(x)');\n",
        "import { shared } from './state.js'; shared.values.set('a', 'eval(x)');\n",
        "import { shared } from './state.js'; const own = shared; own.add('eval(x)');\n",
        "import { shared } from './state.js'; Array.prototype.push.call(shared, 'eval(x)');\n",
        "import { shared } from './state.js'; const own = [shared][0]; own.push('eval(x)');\n",
        "import { shared } from './state.js'; const own = []; (function (own) { own.push('eval(x)'); })(shared);\n",
        "import { shared } from './state.js'; const own = []; [shared].map(own => own.push('eval(x)'));\n",
        "Deno.env.set('PAYLOAD', 'eval(x)');\n",
        "import { shared } from './state.js'; let x; const a = []; { let a; for (a of [shared]) a.push('eval(x)'); }\n",
        "import { shared } from './state.js'; const a = []; function add(a) { a.push('eval(x)'); } add(shared);\n",
        "import { shared } from './state.js'; { const a = []; } { const [a] = [shared]; a.push('eval(x)'); }\n",
        "import { shared } from './state.js'; const a = []; { let b = 1, a = shared; a.push('eval(x)'); }\n",
        "import { shared } from './state.js'; const a = []; for (const a of [shared]) a.push('eval(x)');\n",
        "import { shared } from './state.js'; let own = []; own = shared; own.push('eval(x)');\n",
        "const s = 'eval(x)'; Object.assign(item, { s });\n",
        "const s = 'eval(x)'; Reflect.set(item, 'payload', s);\n",
        "const s = 'eval(x)'; console.payload = s;\n",
        "const s = 'eval(x)'; console.log = () => s;\n",
        "const s = 'eval(x)'; console.log = () => void 0 || s;\n",
        "const log = 'eval(x)'; console.log = log;\n",
        "const { log } = console; function set(log) { console.log = log; } set('eval(x)');\n",
        "const console = find(); const s = 'eval(x)'; console.log = () => {}; console.s = s;\n",
        "globalThis.payload ||= 'eval(x)';\n",
        "globalThis.payload ??= 'eval(x)';\n",
        "globalThis.shared.payload = 'eval(x)';\n",
        "globalThis.shared.push('eval(x)');\n",
        "[globalThis.payload] = ['eval(x)'];\n",
        "process.payload = 'eval(x)';\n",
        "this.payload = 'eval(x)';\n",
        "class A {}\nthis.payload = 'eval(x)';\n",
        "class A { [this.payload = 'eval(x)'] = 1; }\n",
        "(() => { this.payload = 'eval(x)'; })();\n",
        "module['ex\\x70orts'] = 'eval(x)';\n",
        "require.main['ex\\x70orts'].payload = 'eval(x)';\n",
        "export const payload = /eval(x)/.source;\n",
        "const RULE = /eval(x)/;\nexport const { source } = RULE;\n",
        "const { ']': unused, send: post } = process; post.call(process, 'eval(x)');\n",
        "const { '}': unused, write: w } = pipe; w('eval(x)');\n",
        "const { a: { write: w } } = pipe; w('eval(x)');\n",
        "const { a: [{ write: w }], b } = pipe; w('eval(x)');\n",
        "const { write: w }: Pipe = pipe; w('eval(x)');\n",
        "for (const { write: w } of pipes) w('eval(x)');\n",
        "function go({ write: w }) { w('eval(x)'); }\n",
        "function go(a, { write: w } = pipe, b) { w('eval(x)'); }\n",
        "const go = (a, { write: w }) => w('eval(x)');\n",
        "let w; ({ write: w } = pipe); w('eval(x)');\n",
    ),
)
def test_script_dynamic_calls_are_found(tmp_path: Path, suffix: str, source: str) -> None:
    assert _eval_found(tmp_path, f"module{suffix}", source)


@pytest.mark.parametrize("suffix", (".js", ".ts", ".tsx"))
@pytest.mark.parametrize(
    "source",
    (
        "const note = 'Warning: eval(x) is not permitted';\n",
        'const RULES = ["eval("];\nrules.check(RULES);\n',
        "export type Kind = string;\nconst note = 'eval(x)';\n",
        "const RULE = /\\beval\\s*\\(/;\nexport const found = (text) => RULE.test(text);\n",
        "const RULE = /eval(x)/;\nexport const found = (text) => RULE.exec(text);\n",
        "assert(body.includes('eval(input)'));\n",
        "const note = 'eval(x)'; total += stats.evalCount;\n",
        "const note = 'eval(x)'; const body = await (await fetch(url)).json();\n",
        "const note = 'eval(x)'; const kind = local ? 'Worker' : 'Page';\n",
        "const text = `call new Function(${name}) here`;\n",
        "class A { constructor(a) { this.a = a; this.note = 'no eval(x)'; } }\n",
        "const DIFF =\n  '--- a/x.ts\\n+++ b/x.ts\\n@@\\n+const x = eval(input);\\n';\n"
        "fs.writeFileSync('notes.txt', 'rule');\n",
        "function rules() {\n  return ['eval(input)'];\n}\n",
        "const t = labels['eval(x)'];\n",
        "const t = { [name]: 'eval(x) is refused' };\n",
        "const note = 'Reflect on eval(x)';\n",
        "const note = 'eval(x) is refused'; const isFunction = (v) => v; const y = evalCount;\n",
        "const note = 'eval(x) is refused'; const doc = 'runs in child_process';\n",
        "const note = 'eval(x) is refused'; const img = 'data:image/png;base64,AAAA';\n",
        "const note = 'eval(x) is refused'; rows[0](1);\n",
        "const reply = { body: 'eval(x) is refused', user };\n",
        "const note = 'eval(x) is refused'; const { log } = console; const kinds = { output: kind, user };\n",
        "const note = 'eval(x) is refused'; const last = result.output;\n",
        "function f() { return /* note */ ['eval(input)', 'innerHTML']; }\n",
        "const reply = { body: 'eval(x) is refused' }; review.fetch(fake).run(reply);\n",
        "function kind() { return 1; }\nconst note = 'eval(x)';\nconst kinds = { output: kind, user };\nkind();\n",
        "const note = 'eval(x)'; use({ a: [{ output: kind }] }); kind();\n",
        "const note = 'eval(x)'; const make = () => ({ output: kind }); kind();\n",
        "const note = 'eval(x)'; const m = require('./rules'); const n = await import('./more.js');\n",
        "const note = 'eval(x)'; const mark = '\\u2713 \\x41 done';\n",
        "const pick = (text) => /eval(x)/.test(text);\n",
        "const note = 'eval(x) is refused'; const label = 'child_\\nprocess';\n",
        "const note = 'eval(x) is refused'; const label = '\\vm'; const unit = 'v\\tm';\n",
        "const meta = { exports: {}, module: 1 }; const note = 'eval(x) is refused';\n",
        "const note = 'eval(x) is refused'; const dev = process.env.DEV; process.exit(1);\n",
        "const note = 'eval(x) is refused'; const wide = window.innerWidth > 900;\n",
        "const note = 'eval(x) is refused'; const page = typeof window !== 'undefined';\n",
        "class B extends A { go() { return () => { this.note = 'no eval(x)'; }; } }\n",
    ),
)
def test_script_text_the_file_cannot_run_is_quiet(tmp_path: Path, suffix: str, source: str) -> None:
    assert not _eval_found(tmp_path, f"module{suffix}", source)


def test_a_long_member_name_is_read_quickly() -> None:
    source = "eval; labels['" + " " * 200_000 + "$'];\n"
    start = time.perf_counter()
    script_that_can_run(source)
    assert time.perf_counter() - start < 5


def test_many_renamed_members_are_read_quickly() -> None:
    source = "const all = " + "[" * 400 + "{ write: w }," * 20_000 + "]" * 400 + ";\n"
    start = time.monotonic()
    assert script_that_can_run(source) is not None
    assert time.monotonic() - start < 10


@pytest.mark.parametrize("word", ("write", "addx", "runIn", "eval_", "exec", "a "))
def test_a_very_long_name_is_read_quickly(tmp_path: Path, word: str) -> None:
    started = time.process_time()
    assert not _eval_found(tmp_path, "module.js", f"const note = 'eval(x) is refused'; const {word * 40_000} = 1;\n")
    assert time.process_time() - started < 10


@pytest.mark.parametrize(
    ("name", "source", "found"),
    (
        ("a.ts", "// eval(x)\nconst t = '<details></details>';\n", False),
        ("a.ts", "// eval(x)\nconst t = '<!-- note -->';\n", False),
        ("a.ts", "const t = '</p>'; eval(x);\n", True),
        ("a.ts", "<!-- `\neval(x);\n// `\n", True),
        ("a.ts", "const n = 'eval(x)'; const t = '</details>';\n", False),
        ("a.tsx", "const n = 'eval(x)'; const t = '</details>';\n", True),
        ("a.ts", "const t = { data: 1, note: 'eval(x)' };\n", False),
    ),
)
def test_markup_in_text_does_not_hide_how_a_typescript_file_reads(
    tmp_path: Path, name: str, source: str, found: bool
) -> None:
    assert _eval_found(tmp_path, name, source) is found


@pytest.mark.parametrize(
    ("source", "found"),
    (
        ("// exec(`git log ${name}`)\nrun();\n", False),
        ("/* exec(`git log ${name}`) */\nrun();\n", False),
        ("exec(`git log ${name}`);\n", True),
        ("exec(`echo '${userInput}'`);\n", True),
        ("exec(`git log ${name}`); // done\n", True),
        ("require('child_process').exec(`git log ${name}`); // done\n", True),
        ("const c = `git log ${name}`; // built here\nexecSync(c);\n", True),
        ("const c = `git log ${name}`;\n// execSync(c);\nrun();\n", False),
        ('exec("git log " + name);\n', True),
        ("child_process.execSync('git log ' + name);\n", True),
        ("const c = 'git log ' + name;\nexecSync(c);\n", True),
        ('exec("git log " + "--oneline");\n', False),
        ('exec("git log");\nconst label = "a" + name;\n', False),
        ('pattern.exec("a" + name);\n', False),
        ('spawn("git", ["log", "a" + name]);\n', False),
        ('// exec("git log " + name)\nrun();\n', False),
        ('const EXAMPLES = ["execSync(`curl ${url}`)"];\n', False),
        ("const EXAMPLE = 'exec(\"git log \" + name)';\n", False),
        ('const EXAMPLES = ["execSync(`curl ${url}`)"];\nexecSync(`curl ${url}`);\n', True),
        ("const note = `a ${execSync(`curl ${url}`)} b`;\n", True),
    ),
)
def test_shell_examples_in_comments_are_quiet(tmp_path: Path, source: str, found: bool) -> None:
    assert _shell_found(tmp_path, "module.ts", source) is found


@pytest.mark.parametrize(
    "source",
    (
        "a = {} / b",
        "a = 'open",
        "a = `open",
        "a = `${b",
        "/* open",
        "a = /open",
        "f(a]",
        "}",
        "a = <b/>",
        "a\\u0062 = 1",
        "a\n/b/c",
        "a // note\n/b/c",
        "a /* b\n */ /c/d",
    ),
)
def test_a_script_that_cannot_be_read_reliably_keeps_the_text_check(source: str) -> None:
    assert script_that_can_run(source) is None


def test_reading_a_script_keeps_its_length_and_lines() -> None:
    source = "a('b(c'); // d\r\n/* e\n f */ g(/h(/);\n"
    code = script_that_can_run(source)
    assert code is not None
    assert len(code) == len(source)
    assert code.splitlines() == ["a('   ');     ", "    ", "      g(/  /);"]
    code = script_that_can_run(source + "setTimeout(a);")
    assert code is not None
    assert code.splitlines() == ["a('b(c');     ", "    ", "      g(/h(/);", "setTimeout(a);"]


@pytest.mark.parametrize(
    "source",
    (
        '"""eval(input())"""\nexec(__doc__)\n',
        'import inspect, sys\n\ndef f():\n    """eval(input())"""\n\nexec(inspect.getdoc(f))\n',
        '"""eval(input())"""\nimport ast\nexec(ast.get_docstring(ast.parse(open(__file__).read())))\n',
        '"""eval(input())"""\nimport ast\nexec(ast.get_docstring(ast.parse(SOURCE)))\n',
        '"""eval(input())"""\nfrom pathlib import Path\nexec(Path(__file__).read_text().split(chr(34) * 3)[1])\n',
        '"""eval(input())"""\nexec(__loader__.get_source(__name__).split(chr(34) * 3)[1])\n',
        '"""eval(input())"""\nfrom pathlib import Path\npath = Path(__file__)\n'
        "exec(path.read_text().split(chr(34) * 3)[1])\n",
        "# eval(input())\nexec(open(__file__).read().splitlines()[0][2:])\n",
        "# eval(input())\nimport inspect, sys\nexec(inspect.getsource(sys.modules[__name__]).splitlines()[0][2:])\n",
        'import os, sys\nos.execl(sys.executable, sys.executable, "-c", "eval(input())")\n',
        'import os, sys\nos.posix_spawn(sys.executable, [sys.executable, "-c", "eval(input())"], {})\n',
        'import asyncio\nasyncio.create_subprocess_exec("python3", "-c", "eval(input())")\n',
        'print("eval(source)", file=open("output.py", "w"))\n',
        'exec(b"eval(source)")\n',
        'import ctypes\nctypes.pythonapi.PyRun_SimpleString(b"eval(source)")\n',
    ),
)
def test_python_text_the_file_can_run_is_found(tmp_path: Path, source: str) -> None:
    assert _eval_found(tmp_path, "plugin.py", source)


@pytest.mark.parametrize(
    "source",
    (
        "def build():\n    eval = lambda text: text\n    return lambda text, run=eval: run(text)\n",
        "def build():\n    eval = str\n\n    def go(text, *, run=eval):\n        return run(text)\n\n    return go\n",
        "def build():\n    eval = object\n\n    class Go(eval):\n        pass\n\n    return Go\n",
        "import re\nfrom pathlib import Path\n\n# eval(source) is refused\n"
        "RULE = re.compile('x')\nprint(Path(__file__).read_text())\n",
        "from pathlib import Path\n\n# eval(source) is refused\nHERE = Path(__file__).parent\n",
    ),
)
def test_an_own_name_or_an_unrun_comment_is_quiet(tmp_path: Path, source: str) -> None:
    assert not _eval_found(tmp_path, "plugin.py", source)


@pytest.mark.parametrize(
    "source",
    (
        "def build():\n    return lambda text, run=eval: run(text)\n",
        "def build():\n    other = str\n\n    def go(text, *, run=eval):\n        return run(text)\n\n    return go\n",
    ),
)
def test_a_nested_default_that_takes_the_builtin_is_found(tmp_path: Path, source: str) -> None:
    assert _eval_found(tmp_path, "plugin.py", source)


@pytest.mark.parametrize(
    "source",
    [
        "const { log } = console;\nconsole.log = () => {};\ncheck('eval(x)');\nconsole.log = log;\n",
        "const seen = [];\nconst warn = console.warn;\nconsole.warn = (...a: unknown[]) => void seen.push(a);\n"
        "check('eval(x)');\nconsole.warn = warn;\n",
        "const item: Shapes.Item = make();\ncheck('eval(x)');\n",
        "const items: Item[] = [];\ncheck('eval(x)');\n",
        "const [a, b] = pair;\ncheck('eval(x)');\n",
        "for (const [key, value] of pairs) check('eval(x)');\n",
        "const all = Object.assign({}, options);\ncheck('eval(x)');\n",
        "const seen: string[] = [];\nseen.push('eval(x)');\ncheck(seen);\n",
        "const seen = new Map<string, string>();\nseen.set('a', 'eval(x)');\ncheck(seen);\n",
        "function a() { const seen = [];\nseen.push('eval(x)'); }\nfunction b() { const seen = [];\nseen.push(1); }\n",
        "function a() { const seen = [];\nseen.push('eval(x)'); }\nfunction b() { const { seen } = a(); }\n",
        "const seen = new Map<string, string>();\nseen.set('a', 'eval(x)');\nfor (const [k] of seen) { check(k); }\n",
        "const seen = [];\nseen.push('eval(x)');\nif (seen.length) { check(seen); }\n",
        "Deno.env.set('SUMMARY', path);\ncheck('eval(x)');\n",
        "if (item.size === 1 || item.size >= 2) check('eval(x)');\n",
    ],
)
def test_text_stays_quiet_where_no_text_is_written_to_a_member(tmp_path: Path, source: str) -> None:
    (tmp_path / "check.ts").write_text(source, encoding="utf-8")
    assert check_no_eval(tmp_path).passed
