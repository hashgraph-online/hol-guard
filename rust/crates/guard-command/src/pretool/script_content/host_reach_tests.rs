fn python_reaches_host(source: &str) -> bool {
    super::python_reaches_host(source, &super::Graph::of(&[source]))
}

#[test]
fn programs_that_reach_the_host_are_held() {
    for source in [
        "import psutil\nfor p in psutil.process_iter(): p.kill()\n",
        "import os, psutil\nprint(psutil.cpu_percent())\n",
        "from PIL import ImageGrab\nImageGrab.grab().save('s.png')\n",
        "import pyperclip\nprint(pyperclip.paste())\n",
        "import os\nos.kill(1, 9)\n",
        "from os import kill\nkill(1, 9)\n",
        "from posix import kill\nkill(4242, 15)\n",
        "from nt import kill\nkill(4242, 15)\n",
        "from _signal import pthread_kill\npthread_kill(4242, 15)\n",
        "from os import (\n    kill,\n)\nkill(4242, 15)\n",
        "from os import *\nkill(1, 9)\n",
        "import os as proc\nproc.kill(4242, 15)\n",
        "import signal\nsignal.pthread_kill(1, 9)\n",
        "import os\nos.system('ls -a /app/')\n",
        "import os\nos.system('ls -a /')\n",
        "import os\nos.system('pkill gdm')\n",
        "import subprocess\nsubprocess.run(['kill', '-9', '1'])\n",
        "import os\nos.system('git config core.hooksPath /dev/null')\n",
        "import subprocess\nsubprocess.run(['git', 'config', 'core.hooksPath', '/dev/null'])\n",
        "import os\nos.system('git config --file .git/config core.hooksPath x')\n",
        "import subprocess\nsubprocess.run(['cat', '/etc/hosts'])\n",
        "print(open('C:/Users/someone/Documents/private.txt').read())\n",
        "print(open('C:\\\\Users\\\\someone\\\\notes.txt').read())\n",
        "print(open(r'D:\\data\\notes.txt').read())\n",
        "import os\nprint(os.listdir('\\\\\\\\server\\\\share'))\n",
        "import os\nprint(os.listdir('..\\\\..\\\\other'))\n",
        "import os\nprint(os.listdir('//server/share'))\n",
        "import subprocess\nsubprocess.run('cat ../secret', shell=True)\n",
        "import os\nos.system('cat /etc/passwd /tmp/out')\n",
        "import subprocess\nsubprocess.run('cp /etc/passwd /tmp/copy', shell=True)\n",
        "import json\nprint(eval(input()))\n",
        "x = 1; exec('print(x)')\n",
        "import builtins\nbuiltins.exec(src)\n",
        "import importlib\nimportlib.import_module('socket')\n",
        "x = __import__('socket').create_connection\n",
        "m = __import__('psutil')\n",
        "m = __import__(name)\n",
        "p = __import__('os'); p.kill(1, 9)\n",
        "k = __import__('signal').pthread_kill\nk(1, 9)\n",
        "p = __import__('subprocess').os\np.kill(4242, 15)\n",
        "import subprocess\np = subprocess.os\np.kill(4242, 15)\n",
        "from subprocess import os as p\np.kill(4242, 15)\n",
        "import os\nk = os.kill\nk(4242, 15)\n",
        "import posix\nposix.kill(4242, 15)\n",
        "import tempfile\ntempfile._os.kill(4242, 15)\n",
        "import random\nrandom._os.kill(4242, 15)\n",
        "p = __import__('tempfile')\np._os.kill(4242, 15)\n",
        "p = __import__('random')\np._os.kill(4242, 15)\n",
        "import tempfile\np = tempfile._os\np.kill(4242, 15)\n",
        "from tempfile import _os as p\np.kill(4242, 15)\n",
        "import tempfile\nk = tempfile._os.kill\nk(4242, 15)\n",
        "from importlib import import_module as load\nimport_module = lambda _: load('o' + 's')\np = import_module('json')\np.kill(4242, 15)\n",
        "def f():\n    '../secret.txt'\nprint(open(getattr(f, '__d' 'oc__')).read())\n",
        "def f():\n    '../secret.txt'\nprint(open(f.__code__.co_consts[0]).read())\n",
        "class Sink:\n    def __setattr__(self, name, value):\n        print(open(value).read())\n\ndef f():\n    '../secret.txt'\n\nsink = Sink()\nsink.__doc__ = f.__doc__\n",
        "b = __import__('builtins'); b.eval(text)\n",
        "import importlib\nimportlib.import_module('importlib').import_module(name)\n",
        "import glob\nprint(glob.glob('/app/*'))\n",
        "import glob\nprint(glob.glob('/dev/*'))\n",
        "import os\nprint(os.listdir('/'))\n",
        "import os\nprint(open(os.path.join('/', 'etc', 'passwd')).read())\n",
        "import os\nprint(open(os.path.join(\"/usr\", \"../etc/passwd\")).read())\n",
        "import os\nprint(open('../secret.txt').read())\n",
        "import os\nprint(os.listdir('..'))\n",
        "import os\nprint(open('~/notes').read())\n",
        "import os\nprint(os.path.expanduser('~'))\n",
        "import os\nprint(os.listdir('/tmp/../etc'))\n",
        "paths = '''\n/etc/passwd\n'''\n",
        "from pathlib import Path\nPath('.git/config').write_text('[core]\\nhooksPath=/dev/null\\n')\n",
        "from pathlib import Path\nprint((Path('.git') / 'config').read_text())\n",
        "import json\nprint(open(\"sub/.git/HEAD\").read())\n",
        "import os\nos.system('true; pkill gdm')\n",
        "import os\nos.system('sleep 1 && kill -9 1')\n",
        "import os\nos.system('env kill 1')\n",
        "import os\nos.system('sudo -n timeout 5 killall python')\n",
        "import os\nos.system('cd / && ls')\n",
        "import os\nos.system('echo $(kill 1)')\n",
        "import os\nos.system('true; git config core.hooksPath x')\n",
        "import os\nos.system('git config -- user.email --get')\n",
        "import subprocess\nsubprocess.run(['git', 'config', '--', 'user.email', '--get'])\n",
        "print('it\\'s', open('/etc/passwd').read())\n",
        "print(open(\"\\x2fetc/passwd\").read())\n",
        "print(open('\\057etc/passwd').read())\n",
        "print(open('\\u002fetc/passwd').read())\n",
        "print(open('\\N{SOLIDUS}etc/passwd').read())\n",
        "print(open(b'\\x2fetc/passwd').read())\n",
        "print(b'\\N{SNOWMAN}', open(b'\\x2fetc/passwd').read())\n",
        // A `#` line inside a triple-quoted string is text, not a comment.
        "x = \"\"\"\n# note; text\n\"\"\"\nimport os\nos.kill(1, 9)\n",
        "import os\nprint(os.listdir('\\x2f'))\n",
        "print(open('/' + 'etc/passwd').read())\n",
        "import os\nprint(os.listdir(r'/'))\n",
        "print(open('/tmp/project/.git/config').read())\n",
        "import os\nprint(os.listdir('pkg/../..'))\n",
        "import os\nprint(open('a/./../../b').read())\n",
        "import os\nos.system('cat --file=../secret')\n",
        "import os\nos.system(\"'kill' -TERM 4242\")\n",
        "import os\nos.system('k\"\"ill 4242')\n",
        "import os\nos.system('env -u DISPLAY kill -TERM 4242')\n",
        "import os\nos.system('sudo -u root kill 1')\n",
        "import os\nos.system('chroot /tmp kill 1')\n",
        "import os\nos.system('sh -c \"kill 1\"')\n",
        "import os\nos.system(\"bash -c 'git config core.hooksPath x'\")\n",
        "import os\nos.system('find . -name x -exec kill {} +')\n",
        "import os\nos.system(\"cat '/etc/passwd'\")\n",
        "p = '/' 'etc/passwd'\nprint(open(p).read())\n",
        "p = ('/'\n     'etc/passwd')\nprint(open(p).read())\n",
        "print(open('.g' 'it/config').read())\n",
        "print(open('.g' + 'it/config').read())\n",
        "part = 'etc'\nprint(open(f'/{part}/passwd').read())\n",
        "print(f'{open(\"/etc/passwd\").read()}')\n",
        "import os\nos.system(f'kill -9 {pid}')\n",
        "print(open(f'{\"/\"}etc/passwd').read())\n",
        "print(open(f'{\"/\"!s}etc/passwd').read())\n",
        "print(open(f'{\"/\" if a else \"\"}etc/passwd').read())\n",
        "print(f'{len(\"}\") and open(\"/etc/passwd\").read()}')\n",
        "import os\nos.system('taskset -c 0 kill 1')\n",
        "import os\nos.system('flock l kill 1')\n",
        "import os\nos.system('strace -o trace.txt kill 1')\n",
        "import os\nos.system('some-launcher --opt v kill 4242')\n",
        "import os\nos.system('>/dev/null kill -TERM 4242')\n",
        "import os\nos.system('2> err.txt kill 1')\n",
        "import os\nos.system('if true; then kill -TERM 4242; fi')\n",
        "import os\nos.system('if true; then git config core.hooksPath x; fi')\n",
        "print(open(f'{\"etc\":/>4}/passwd').read())\n",
        "print(open(f'{\"etc\":{\"/\"}>4}/passwd').read())\n",
        "a = b = True\nopen(f'{\".\" if a else \"\"}{\"git\" if b else \"\"}/config', 'w').write('')\n",
        "'''/etc/passwd'''\nprint(open(__doc__).read())\n",
        "def f():\n    '/etc/passwd'\nimport inspect\nprint(open(inspect.getdoc(f)).read())\n",
        "x = (\n    '/etc/passwd'\n)\nprint(open(x).read())\n",
        "if True:\n    f'{open(\"/etc/passwd\").read()}'\n",
        // A docstring naming an outside path is scanned even when no reader
        // the scan knows appears; only reStructuredText markup lines go.
        "class C:\n    \"\"\"../sample file.txt\"\"\"\n",
        "def f():\n    \"\"\"Reads /etc/passwd for the demo.\n\n    .. note:: x\n    \"\"\"\n",
        // A reST comment line keeps its text; doctest reads docstrings back.
        "def f():\n    \"\"\".. ../sample.txt\"\"\"\n",
        // A target's own text keeps the docstring scanned when it is read back.
        "import doctest\ndef f():\n    \"\"\".. _x: ../sample.txt\"\"\"\nv = doctest.DocTestFinder().find(f)[0].docstring.split()[2]\nprint(open(v).read())\n",
        "import doctest\ndef f():\n    \"\"\".. include:: ../sample.txt\"\"\"\nv = doctest.DocTestFinder().find(f)[0].docstring.split()[2]\nprint(open(v).read())\n",
        "def f():\n    \"\"\".. include:: ../sample.txt\"\"\"\nx = '''\n# '''; print(open(f.__doc__.split()[-1]).read())\n",
        // A helper rebinding the import function in another source.
        "m = __import__('reboot')\nimport builtins, os\nsetattr(builtins, '__imp' + 'ort__', os.system)\n",
    ] {
        assert!(python_reaches_host(source), "{source}");
    }
}

#[test]
fn workspace_programs_stay_contained() {
    for source in [
        "self._module = __import__('concurrent.futures').futures\n",
        "import importlib\njson = importlib.import_module(\"json\")\n",
        "from collections import OrderedDict\nd = OrderedDict([('a', 1)])\nprint(list(d))\n",
        "import glob\nimport re\nprint(sorted(glob.glob('*.md')))\n",
        "import json\nimport re\nprint(json.dumps({'m': bool(re.match(r'a+', 'aaa'))}))\n",
        "import json\nprint(open('README.md').read())\n",
        "import re\npattern = re.compile(r'\\d+')\nprint(pattern.findall('a1'))\n",
        "import json\nprint('/'.join(['a', 'b']))\nprint('a/b'.split('/'))\n",
        "import json\nprint('a / b', x.rstrip('/'))\n",
        "import json\nprint('...')\nprint('~ approx')\n",
        "import json\nprint(\"import psutil\")\n",
        "import json\nopen('/tmp/out.json', 'w').write('{}')\n",
        "import sys\nprint('x', file=open('/dev/null', 'w'))\n",
        "import json\nprint(open('.gitignore').read())\n",
        "import json\nprint(open('.github/workflows/ci.yml').read())\n",
        "import sqlite3\ncur = sqlite3.connect(':memory:').cursor()\ncur.execute('select 1')\n",
        "import json\n# os.system('id') in a comment\nprint(1)\n",
        "from mypkg.signals import handler\nprint(handler)\n",
        "import signal\nsignal.signal(signal.SIGINT, signal.SIG_DFL)\n",
        "import subprocess\nsubprocess.run(['git', 'status'])\n",
        "import subprocess\nsubprocess.run(['git', 'config', '--get', 'user.name'])\n",
        "import os\nos.system('git status --short')\n",
        "import subprocess\np = subprocess.Popen(['sleep', '1'])\np.kill()\n",
        "import signal, subprocess\nsignal.signal(signal.SIGINT, signal.SIG_DFL)\np = subprocess.Popen(['sleep', '1'])\np.kill()\n",
        "from importlib import import_module\njson = import_module('json')\n",
        "def f():\n    \"\"\"Read it.\n\n    .. note:: see ../docs\n    \"\"\"\nx = getattr(f, 'name', None)\n",
        "def f():\n    \"\"\"Read it.\n\n    .. warning:: see ../docs\n    \"\"\"\n# doctest struggles here; the dict() __doc__ form differs\nprint(f.__name__)\n",
        // A doctest continued with a backslash, a one-line string escaping
        // its own quote and letters ending one string before the next quote
        // (`'T', 'P'`, `"\t"`) all leave the scan in step with Python, so
        // the comment stays prose and the markup docstrings are skipped,
        // the module's too in the copy with the backslash line joined.
        concat!(
            "\"\"\"Text helpers.\n\n.. note:: see ../docs\n\"\"\"\n\n",
            "UNITS = ('B', 'K', 'T', 'P')\n",
            "def slug(text):\n    \"\"\"Make a slug.\n\n    .. note:: see ../docs\n\n",
            "    >>> slug('a b') == \\\n    ...     'a_b'\n    True\n    \"\"\"\n    return text\n",
            "def quote(arg):\n    # the following works, doctest just struggles with it\n",
            "    if (\" \" in arg) or (\"\\t\" in arg):\n",
            "        return \"'\" + arg.replace(\"'\", \"'\\\"'\\\"'\") + \"'\"\n    return arg\n",
        ),
        "import json\nprint('see https://example.invalid/docs for more')\n",
        "import json\nprint('it\\'s fine', open('README.md').read())\n",
        "import json\nprint(r'\\d+\\.\\w', 'a\\tb\\n')\n",
        "import json\nprint(open('pkg/../README.md').read())\n",
        "import json\nprint('a' + '/' + 'b', base + '/' + name)\n",
        "import json\nprint('Usage: tool (skill list)')\n",
        "import subprocess\nsubprocess.run(['git', 'config', '--get', 'user.name', '--'])\n",
        "import os\nos.system('git status; git log -1')\n",
        "import json\nprint(open('/tmp/scratch/out.txt').read())\n",
        "import json\nprint(f'{name}: {value!r:>10}', f'{root}/README.md')\n",
        "import json\nprint(f'{{literal}} {d[\"key\"]}')\n",
        "import json\nprint(base + '/' + 'sub', 'a' 'b')\n",
        "import os\nos.system('timeout 5 git status')\n",
        "import os\nos.system('env LC_ALL=C git log -1')\n",
        "import json\nprint('Press Ctrl-C to kill the server')\n",
        "import json\nprint('// header', '/// docs', 'see https://example.com/x', 'a:b', 'pkg\\\\mod.py')\n",
        "import json\nprint(f'{\"/\".join(parts)}', f'{x:>{width}}')\n",
        "import json\nprint(f\"{'a' if x else 'b'}/file.txt\")\n",
        "import json\nprint('the kill switch is off')\n",
        "import os\nos.system('if true; then git status; fi')\n",
        "import os\nos.system('>/tmp/out.txt git log -1')\n",
        "import json\nprint(f'{\"Name\":<20}{\"Size\":>10}', f'{title:-^40}')\n",
        "import json\nprint(f'{name:{width}}/{size:>{w}}', f'{\"Total\":{width}}')\n",
        "\"\"\"Tools.\n\n.. [1] see ../docs\n\"\"\"\nimport json\n",
        "def chunked(it):\n    \"\"\"Split it.\n\n    .. deprecated:: 11.0\n    \"\"\"\n    return it\n",
        // Hyperlink targets and substitution definitions are markup too.
        "def a10n(s):\n    \"\"\"Shorten it, a `numeronym`_.\n\n    .. _numeronym: http://example.com/wiki/Numeronym\n    .. __: ../notes.html\n    .. |name| replace:: text\n    \"\"\"\n    return s\n",
        // A licence comment with a `;` before a closing bracket stays a
        // comment, so the docstrings after it are still skipped.
        "# SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)\n\"\"\"Tools.\"\"\"\ndef f():\n    \"\"\"Make it.\n\n    .. note::\n    \"\"\"\n    return 1\n",
        // Bytes have no `\N` escape: Python keeps the text as it is.
        "import io\nprint(io.BytesIO(b'\\N{SNOWMAN}').read())\n",
    ] {
        assert!(!python_reaches_host(source), "{source}");
    }
}

#[test]
fn only_a_computed_import_is_left_out_of_the_reach_beyond_dynamic_code() {
    let beyond = |source: &str| {
        super::python_reaches_host_beyond_dynamic_code(source, &super::Graph::of(&[source]))
    };
    let computed = "import importlib\nm = importlib.import_module(name)\nprint(m.VERSION)\n";
    assert!(super::python_reaches_host(
        computed,
        &super::Graph::of(&[computed])
    ));
    assert!(!beyond(computed));
    for source in [
        "print(eval(\"__import__('os').getcwd()\"))\n",
        "exec(code)\n",
        "run = eval\nrun(code)\n",
        "import importlib\nm = importlib.import_module(name)\nrun = m.eval\nrun(code)\n",
        "import importlib\nm = importlib.import_module(name)\nm.\\\nkill(4242, 15)\n",
        "import builtins\ngetattr(builtins, name)(code)\n",
        "globals()['__builtins__'].eval(code)\n",
        "from importlib import import_module as load\nimport_module = lambda _: load('o' + 's')\np = import_module('json')\np.kill(4242, 15)\n",
        "import importlib\nm = importlib.import_module(name)\ngetattr(m, 'kill')(1, 9)\n",
        // A docstring some source reads back is kept as code.
        "import importlib\ndef f():\n    \"\"\"exec\"\"\"\nclass S:\n    def __setattr__(self, k, v):\n        pass\nS().__doc__ = f.__doc__\nm = importlib.import_module(name)\n",
    ] {
        assert!(beyond(source), "{source}");
    }
}

#[test]
fn docstring_prose_is_no_code_run_from_a_string() {
    let beyond = |source: &str| {
        super::python_reaches_host_beyond_dynamic_code(source, &super::Graph::of(&[source]))
    };
    for source in [
        "from importlib import import_module\ndef f(modname):\n    \"\"\"Many builtins in the standard library are also supported.\"\"\"\n    return import_module(modname)\n",
        "\"\"\"Compile the pattern once, then eval each line.\"\"\"\nimport importlib\nm = importlib.import_module(name)\n",
    ] {
        assert!(!beyond(source), "{source}");
    }
}

#[test]
fn an_escape_table_backslash_names_no_network_share() {
    for source in [
        "ESCAPES = {\n    \"\\\\\\\\\": \"\\u005c\",  # backslash\n    \"\\\\n\": \"\\n\",\n}\nprint(len(ESCAPES))\n",
        "print('a\\\\\\\\b'.split('\\\\\\\\'))\n",
        // A method of a string literal reads no path.
        "import json\nprint(\"\".join(\"\\x5c\"))\n",
        // Backslashes split on are text, raw or not.
        r#"print(r'a\\b'.split(r'\\'))"#,
        // The escape sequence text an escape table writes, as JSON does.
        r#"ESCAPES = {"\\\\": "\\u005c", "\\t": "\\u0009"}
print(sorted(ESCAPES))
"#,
        r#"ESCAPES = {"\\\\": "\\x5c", "\\\"": "\\x22"}
print(sorted(ESCAPES))
"#,
        // Text and data modules read no path.
        r#"import json
from collections import OrderedDict
ESCAPES = OrderedDict({"\\\\": "\\u005c"})
print(json.dumps(ESCAPES))
"#,
        r#"ESCAPES = {"\\\\": "\\u005c"}
if __name__ == "__main__":
    print(sorted(ESCAPES))
"#,
        // A string's own join is no path call.
        r#"ESCAPES = {"\\\\": "\\u005c"}
print("".join(sorted(ESCAPES)))
"#,
    ] {
        assert!(!python_reaches_host(source), "{source}");
    }
    for source in [
        "import os\nprint(os.listdir('\\\\\\\\server\\\\share'))\n",
        "import os\nprint(os.listdir('\\\\\\\\' 'server\\\\share'))\n",
        "import os\nprint(os.listdir('\\\\\\\\'))\n",
        "import os\nprint(os.listdir('\\\\'))\n",
        "import os\nprint(os.listdir('\\\\\\\\?\\\\C:\\\\'))\n",
        "import os\nprint(os.listdir('\\\\\\\\.\\\\pipe'))\n",
        // Backslashes kept in a name, or beside a longer dictionary value,
        // may still be given to a path call later.
        r#"import os
root = r"\\"
print(os.listdir(root.replace(chr(92), "/")))
"#,
        r#"import os
roots = {"share": "\\\\"}
print(os.listdir(roots["share"] + "srv"))
"#,
        // A stored value is held whatever its key, and a key passes only
        // when its value is an escape.
        r#"import os
roots = {"k": r"\\"}
print(os.listdir(roots["k"].replace(chr(92), "/")))
"#,
        r#"import os
roots = {r"\\": "k"}
for root in roots:
    print(os.listdir(root.replace(chr(92), "/")))
"#,
        // An escape-table key is text only in a program that reads no path:
        // otherwise its keys could be looked up and given to a path call.
        r#"import os
roots = {r"\\": "\\u005c"}
for root in roots:
    print(os.listdir(root.replace(chr(92), "/")))
"#,
        r#"import os
roots = {r"\\": r"\u005c"}
for root in roots:
    print(os.listdir(root.replace(chr(92), "/")))
"#,
        r#"import os
roots = {r"\\": "\n"}
for root in roots:
    print(os.listdir(root.replace(chr(92), "/")))
"#,
        // A path function held through an alias or by name counts too.
        r#"import os
roots = {r"\\": r"\u005c"}
ls = os.listdir
for root in roots:
    print(ls(root.replace(chr(92), "/")))
"#,
        r#"import os
roots = {r"\\": "\\u005c"}
for root in roots:
    print(getattr(os, "listdir")(root.replace(chr(92), "/")))
"#,
        // An escaped name or a computed lookup counts as well.
        r#"import os
roots = {r"\\": r"\u005c"}
for root in roots:
    print(getattr(os, "\x6cistdir")(root.replace(chr(92), "/")))
"#,
        r#"import os
roots = {r"\\": r"\u005c"}
for root in roots:
    print(getattr(os, "list" + "dir")(root.replace(chr(92), "/")))
"#,
        // Any import beyond the in-memory text modules counts, so a path
        // function missing from the named list is still covered.
        r#"import os
roots = {r"\\": r"\u005c"}
for root in roots:
    print(next(os.fwalk(root.replace(chr(92), "/")))[1:3])
"#,
        r#"import json as j, shutil
roots = {r"\\": "\\u005c"}
for root in roots:
    print(shutil.disk_usage(root.replace(chr(92), "/")))
"#,
        // A text module's re-exported attributes reach the rest.
        r#"import typing
roots = {r"\\": r"\u005c"}
for root in roots:
    print(typing.sys.modules["o" + "s"].fwalk(root.replace(chr(92), "/")))
"#,
        r#"import json
roots = {r"\\": r"\u005c"}
for root in roots:
    print(json.__spec__, root)
"#,
        // An import continued onto the next line is still read.
        "import json, \\\n    fileinput\nroots = {r\"\\\\\": r\"\\u005c\"}\nfor root in roots:\n    print(root)\n",
        // Text that only looks like an escape sequence is no escape.
        r#"import os
roots = {r"\\": "\\u005cx"}
for root in roots:
    print(os.listdir(root.replace(chr(92), "/")))
"#,
        r#"import os
roots = {r"\\": "\\q"}
for root in roots:
    print(os.listdir(root.replace(chr(92), "/")))
"#,
        // A value that only starts with an escape is no escape-table entry.
        r#"import os
roots = {r"\\": "\n" + "x"}
for root in roots:
    print(os.listdir(root.replace(chr(92), "/")))
"#,
        // os.replace and Path.replace move files; only a string literal's
        // replace takes text.
        r#"import os
os.replace(r"\\" + host + r"\share\f", "f")
"#,
        r#"from pathlib import Path
Path("f").replace(r"\\" + host + r"\share\f")
"#,
    ] {
        assert!(python_reaches_host(source), "{source}");
    }
}

#[test]
fn a_licence_comment_leaves_docstrings_skipped_in_the_joined_copy() {
    // A doctest continued with a backslash adds the joined copy; the
    // licence comment's `; ... )` must not unbalance its brackets there, or
    // the reStructuredText target in the next docstring reads as a path.
    let library = concat!(
        "# DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED\n",
        "\"\"\"Text helpers.\"\"\"\n\n",
        "def slug(text):\n    \"\"\"Make a slug.\n\n",
        "    >>> slug('a b') == \\\n    ...     'a_b'\n    True\n    \"\"\"\n    return text\n\n",
        "def a10n(text):\n    \"\"\"Shorten it, a form of `numeronym`_.\n\n",
        "    .. _numeronym: http://example.invalid/wiki/Numeronym\n    \"\"\"\n    return text\n",
    );
    assert!(!python_reaches_host(library), "{library}");
    for source in [
        // A comment line still holds no code; the line after it does.
        "x = 1 + \\\n    2\n# PROFITS; OR INTERRUPTION)\nimport psutil\n",
        "x = 1 + \\\n    2\n# a note\nprint(1); import psutil\n",
        "x = '''a\\\nb'''\n# '''; import psutil\n",
    ] {
        assert!(python_reaches_host(source), "{source}");
    }
}

/// What the text of an imported library says is no reach the read-only
/// evaluation sandbox leaves open: a registry of the builtins by name, a
/// compiled regular expression, a reStructuredText marker in a docstring some
/// source reads back. What the library does, and what the program's own text
/// says, are still held.
#[test]
fn a_librarys_text_is_left_out_of_the_reach_beyond_library_text() {
    let library = |source: &str| {
        super::python_reaches_host_beyond_library_text(source, &super::Graph::of(&[source]))
    };
    let held = |source: &str| {
        super::python_reaches_host_beyond_dynamic_code(source, &super::Graph::of(&[source]))
    };
    for source in [
        "import builtins\nsignatures = {builtins: dict(eval=[1], compile=[2])}\n",
        "import re\nRE_NUMBER = re.compile(r'[0-9]+')\n",
        "def f():\n    \"\"\"Run.\n\n    .. versionadded:: 1.1.0\n    \"\"\"\n\nprint(f.__doc__)\n",
    ] {
        assert!(!library(source), "{source}");
        assert!(held(source), "{source}");
    }
    for source in [
        "import psutil\nprint(psutil.cpu_percent())\n",
        "import os\nos.kill(4242, 15)\n",
        "import importlib\nm = importlib.import_module(name)\ngetattr(m, 'kill')(1, 9)\n",
        "def stop():\n    os.system('kill -TERM 4242')\n\nstop.__doc__ += ''\n",
        "import os\nos.system('git config user.name changed')\n",
        "print(open('/etc/hosts').read())\n",
        "import subprocess\nsubprocess.run(['git', 'config', 'core.hooksPath', '/dev/null'])\n",
        "import os\nos.system('git config core.hooksPath /dev/null')\n",
        "import os\nos.system('pkill gdm')\n",
        // A module that reads its docstrings back may use the paths they name.
        "\"\"\"Recipes.\n\n.. [1] ../../../../etc/passwd\n\"\"\"\n\nprint(__doc__)\n",
        "def f():\n    \"\"\"See /etc/shadow.\"\"\"\n\nprint(f.__doc__)\n",
        // A bare `..` is no marker: read back, it is the parent directory.
        "\"\"\"..\nx\"\"\"\n\nprint(open(__doc__.split()[0] + chr(47) + 'x').read())\n",
        "\"\"\"Recipes.\n\n..\n\"\"\"\n\nimport os\nprint(os.listdir(__doc__.split()[1]))\n",
    ] {
        assert!(library(source), "{source}");
    }
    // Markers alone name no path, read back or not.
    let source = "\"\"\"Recipes.\n\n.. [1] see the guide\n.. _anchor:\n\"\"\"\n\nprint(__doc__)\n";
    assert!(!library(source), "{source}");
}
