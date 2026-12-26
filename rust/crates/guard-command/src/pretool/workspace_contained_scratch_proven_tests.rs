use super::reads_only;
use crate::pretool::script_content::Language;

#[test]
fn a_python_script_that_only_reads_is_proven() {
    for script in [
        "print(open('rows.txt').read(), end='')\n",
        "open('rows.txt', 'rb').read()\n",
        "open('rows.txt', mode='r', encoding='utf-8')\n",
        "import json\nfrom pathlib import Path\nprint(json.loads(Path('a.json').read_text()))\n",
        "from pathlib import Path\nwith Path('a').open('r') as handle:\n    pass\n",
        "import sys\nfor line in open('rows.txt'):\n    sys.stdout.write(line.replace('a', 'b'))\n",
        "# open(p, 'w') in a comment\nprint('call eval() here')\n",
        "def count(rows):\n    return len(rows)\nprint(f\"{count([1])} rows\")\n",
    ] {
        assert!(reads_only(Language::Python, script), "{script}");
    }
}

#[test]
fn a_python_open_not_proven_to_read_is_refused() {
    for script in [
        "access = \"w\"\nopen('out', access)\n",
        "open('out', mode=access)\n",
        "open('out', *modes)\n",
        "import io\nio.open('out', 'w')\n",
        "from pathlib import Path\nPath('out').open('a')\n",
        "import os\nos.open('out', flags)\n",
        "o = open\no('out', 'w')\n",
        "getattr(__builtins__, 'op' + 'en')('out', 'w')\n",
        "exec(\"open('out', 'w')\")\n",
        "eval(text)\n",
        "import os\nlist(map(os.remove, names))\n",
        "from pathlib import Path\nPath('a').replace('b')\n",
        "from pathlib import Path\nsave = Path('a').write_text\nsave('x')\n",
        "import shutil\n",
        "import helper\n",
        "print(f\"{open('out', 'w')}\")\n",
        "handlers[0]('out')\n",
    ] {
        assert!(!reads_only(Language::Python, script), "{script}");
    }
}

#[test]
fn a_node_script_is_proven_only_when_it_reads() {
    for script in [
        "const fs = require('fs');\nconsole.log(fs.readFileSync('rows.txt', 'utf8'));\n",
        "const { readFileSync } = require('node:fs');\nprocess.stdout.write(readFileSync('a'));\n",
    ] {
        assert!(reads_only(Language::Node, script), "{script}");
    }
    for script in [
        "const fs = require('fs');\nconst how = 'w';\nfs.openSync('out', how);\n",
        "const fs = require('fs');\nfs['write' + 'FileSync']('out', 'x');\n",
        "const fs = require('fs');\nconst other = fs;\nother.rmSync('out');\n",
        "require('fs').writeFileSync('out', 'x');\n",
        "const run = require('child_process');\n",
        "eval(code);\n",
    ] {
        assert!(!reads_only(Language::Node, script), "{script}");
    }
}

#[test]
fn text_the_interpreter_would_split_or_decode_otherwise_is_refused() {
    for script in [
        "# note\ropen('out', 'w')\n",
        "# -*- coding: utf-7 -*-\n# +AAo-open\n",
        "#!/usr/bin/env python3\n# vim: set fileencoding=latin-1 :\n",
        "\u{feff}print(1)\n",
    ] {
        assert!(!reads_only(Language::Python, script), "{script:?}");
    }
    for script in [
        "// note\rrequire('fs').rmSync('out');\n",
        "// note\u{2028}run();\n",
        "// note\u{2029}run();\n",
        "<!-- `\nrun();\n// `\n",
        "let a = 1;\n--> `\n",
        "if (1) /'/; run(); /'/;\n",
        "void /'/; run(); /'/;\n",
        "const half = 4 / 2;\n",
    ] {
        assert!(!reads_only(Language::Node, script), "{script:?}");
    }
    for script in [
        "# -*- coding: utf-8 -*-\r\nprint(1)\r\n",
        "# encoding of the rows: see below\nprint(1)\n",
    ] {
        assert!(reads_only(Language::Python, script), "{script:?}");
    }
}

#[test]
fn a_python_form_that_reaches_a_write_another_way_is_refused() {
    for script in [
        "print(t\"{open('o','w')}\")\n",
        "print(f\"\"\"{1 # }\n + open('o','w')}\"\"\")\n",
        "from operator import methodcaller\nlist(map(methodcaller('unlink'), rows))\n",
        "from argparse import FileType\nArgumentParser\n",
        "from typing import get_type_hints\n",
        "from dataclasses import builtins\n",
        "from json import codecs\ncodecs.open('b', 'w')\n",
        "from sys import path\n",
        "import sys\nsys.path.insert(0, 'lib')\nimport json\n",
        "handle = reader.open('b', 'w')\n",
        "from pathlib import Path\nsomething.open('w')\n",
    ] {
        assert!(!reads_only(Language::Python, script), "{script}");
    }
}

#[test]
fn a_node_member_named_some_other_way_is_refused() {
    for script in [
        "[1].map(process['mainModule']['require']);\n",
        "[].forEach([]['constructor']['constructor']);\n",
        "const {['constructor']: make} = [];\n",
        "const {'constructor': make} = [];\n",
        "const list = []; list?.['constructor'];\n",
        "const make = ''['constructor'];\n",
        "const p = process;\n",
        "const c = console;\n",
        "const path = require('path');\nconsole.log(path);\n",
        "const { a } = require('util');\nrequire`fs`;\n",
    ] {
        assert!(!reads_only(Language::Node, script), "{script}");
    }
    for script in [
        "const rows = [1, 2];\nconsole.log(rows[0], [rows]);\n",
        "console.log(process.argv[2]);\n",
    ] {
        assert!(reads_only(Language::Node, script), "{script}");
    }
}

#[test]
fn a_shell_script_is_proven_only_when_every_command_reads() {
    use super::super::shell_reads_only;
    for script in [
        "cat rows.txt\nsort rows.txt | uniq -c\n",
        "# a comment\n\ntail -n 5 rows.txt\n",
    ] {
        assert!(shell_reads_only(script), "{script}");
    }
    for script in [
        "sort -uo out in\n",
        "sort --outp=out in\n",
        "sort --comp=prog in\n",
        "cat() { rm x; }\ncat\n",
        "function cat { rm x; }\ncat\n",
        "cat() {\n  rm x\n}\ncat\n",
        "rows=1\n",
        "PATH=.\ncat rows.txt\n",
        "uniq - out\n",
        "file -C -m magic\n",
        "rg --pre ./helper x .\n",
        "rg --pre=./helper x\n",
        "rg --pre-glob=*.z x\n",
        "rg --hostname-bin=./helper x\n",
        "rg --search-zip x\n",
        "rg -z x\n",
        "sort rows.txt \\\ncat -o out\n",
    ] {
        assert!(!shell_reads_only(script), "{script}");
    }
}

#[cfg(unix)]
#[test]
fn a_neighbour_with_a_standard_module_name_stands_in_for_it() {
    let folder = std::env::temp_dir().join(format!("guard-shadow-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let script = folder.join("s.py");
    let text = "import json\nprint(json.dumps(1))\n";
    std::fs::write(&script, text).unwrap();
    std::fs::write(folder.join("rows.py"), "rows = 1\n").unwrap();
    assert!(!super::shadowed(&script, text));
    for name in ["json.py", "codecs.py", "_json.so", "gettext.pyc"] {
        let neighbour = folder.join(name);
        std::fs::write(&neighbour, "open('out', 'w')\n").unwrap();
        assert!(super::shadowed(&script, text), "{name}");
        assert!(!super::shadowed(&script, "print(1)\n"), "{name}");
        std::fs::remove_file(neighbour).unwrap();
    }
    std::fs::create_dir(folder.join("shutil")).unwrap();
    assert!(super::shadowed(&script, text));
    std::fs::remove_dir_all(folder).unwrap();
}

#[test]
fn a_node_read_that_could_empty_its_file_is_refused() {
    for script in [
        "const fs = require('fs');\nfs.readFileSync('kept', { flag: 'w+' });\n",
        "const fs = require('fs');\nfs.readFileSync('kept', JSON.parse('{\"flag\":\"w+\"}'));\n",
        "require('fs').readFileSync(...['kept', how]);\n",
        "const { readFileSync } = require('fs');\nreadFileSync('kept', how);\n",
        "const { readFileSync } = require('fs');\n['kept', how].reduce(readFileSync);\n",
        "const { readFileSync } = require('fs');\nconst read = readFileSync;\n",
        "const list = [arguments[1]];\n",
    ] {
        assert!(!reads_only(Language::Node, script), "{script}");
    }
    for script in [
        "const fs = require('fs');\nconsole.log(fs.readFileSync('a', { encoding: 'utf8' }));\n",
        "const fs = require('fs');\nconsole.log(JSON.parse(fs.readFileSync(process.argv[2])));\n",
        "const { existsSync, readFileSync } = require('fs');\nconsole.log(readFileSync('a', 'utf8'));\n",
        "const { readFileSync, existsSync } = require('fs');\nconsole.log(existsSync('a'));\n",
    ] {
        assert!(reads_only(Language::Node, script), "{script}");
    }
}

#[test]
fn a_python_path_moved_or_copied_like_text_is_refused() {
    for script in [
        "from pathlib import Path\nPath.replace(Path('a'), 'b')\n",
        "import pathlib\npathlib.Path.replace('a', 'b')\n",
        "from pathlib import Path\nkind = Path\nkind.replace('a', 'b')\n",
        "from pathlib import Path\nkinds = {name: Path}\nkinds.get(0).replace('a', 'b')\n",
        "from pathlib import Path\nPath('a').replace(*['b'], *[])\n",
        "from pathlib import Path\nPath('a').copy('b')\n",
        "from pathlib import Path\nkeep = Path('a').copy\nmap(keep, rows)\n",
    ] {
        assert!(!reads_only(Language::Python, script), "{script}");
    }
    for script in [
        "from pathlib import Path\nprint(Path('a').read_text().replace('x', 'y'))\n",
        "from pathlib import Path\ndef show(at: Path) -> Path:\n    print(at.name.replace('x', 'y'))\nshow(Path('a'))\n",
        "rows = [1]\nprint(rows.copy())\n",
    ] {
        assert!(reads_only(Language::Python, script), "{script}");
    }
}
