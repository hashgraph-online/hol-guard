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
