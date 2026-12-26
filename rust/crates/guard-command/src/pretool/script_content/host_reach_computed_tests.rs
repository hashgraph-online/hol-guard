use super::{
    python_reaches_host_beyond_library_symbols, python_reaches_host_beyond_library_text, Graph,
};

fn library(source: &str) -> bool {
    python_reaches_host_beyond_library_text(source, &Graph::of(&[source]))
}

/// A directive written with one colon (`.. note:`) is markup like
/// `.. note::`, so a library that reads its docstrings back, as a
/// statistics module copying `func.__doc__` does, is not held for it.
#[test]
fn a_one_colon_directive_in_a_docstring_read_back_is_markup() {
    for source in [
        concat!(
            "class Stats:\n    def trim(self, amount=0.15):\n",
            "        \"\"\"Cut values off each end.\n\n        .. note:\n\n",
            "            This operation modifies the data in-place.\n\n        \"\"\"\n",
            "        return amount\n\ndoc = Stats.trim.__doc__ or ''\n",
        ),
        "\"\"\"Recipes.\n\n.. seealso: the guide\n.. version-added: 2.0\n\"\"\"\n\nprint(__doc__)\n",
        // Windows line endings, as a file read from disk keeps them.
        "\"\"\"Recipes.\r\n\r\n.. note:\r\n.. seealso:: x\r\n\"\"\"\r\n\r\nprint(__doc__)\r\n",
    ] {
        assert!(!library(source), "{source}");
    }
}

/// Only the marker goes. A path after it, a path in the marker's place, and
/// a bare `..` read back are still held.
#[test]
fn a_one_colon_directive_keeps_the_paths_around_it() {
    for source in [
        "\"\"\"Recipes.\n\n.. note: ../../../../etc/passwd\n\"\"\"\n\nprint(__doc__)\n",
        "\"\"\"Recipes.\r\n\r\n.. note: ../../../../etc/passwd\r\n\"\"\"\r\n\r\nprint(__doc__)\r\n",
        "\"\"\"Recipes.\n\n.. ../../etc/passwd: x\n\"\"\"\n\nprint(__doc__)\n",
        "\"\"\"Recipes.\n\n.. /etc/shadow: x\n\"\"\"\n\nprint(__doc__)\n",
        "\"\"\"Recipes.\n\n.. note:/etc/passwd\n\"\"\"\n\nprint(__doc__)\n",
        "\"\"\"..\nx\"\"\"\n\nprint(open(__doc__.split()[0] + chr(47) + 'x').read())\n",
    ] {
        assert!(library(source), "{source}");
    }
}

/// A lexer's operator table and a parser's escapes read as the home directory
/// and a drive's root. They are left out for the caller that asks the
/// `python -c` rule too; a path a module names and what it does are not.
#[test]
fn a_librarys_symbols_are_left_to_the_python_c_rule() {
    let past_symbols =
        |source: &str| python_reaches_host_beyond_library_symbols(source, &Graph::of(&[source]));
    for source in [
        "OPERATORS = {'+': 'add', '~': 'tilde', '/': 'div'}\n",
        "print(open('a.txt').read())\nTILDE = '~'\n",
        "OPERATORS = {'~': 'tilde'}\nprint(OPERATORS.__doc__)\n",
    ] {
        assert!(library(source), "{source}");
        assert!(!past_symbols(source), "{source}");
    }
    for source in [
        "import os\nHOME = os.path.expanduser('~')\n",
        "import os\nprint(os.listdir('~'))\n",
        "import os\nCACHE = os.path.expanduser('~/.cache/pkg')\n",
        "NAME = '~' '/.netrc'\n",
        "NAME = '~' + 'root'\n",
        "print(open('../notes.txt').read())\n",
        "print(open('/etc/hosts').read())\n",
        "import psutil\nprint(psutil.cpu_percent())\n",
        "import os\nos.kill(4242, 15)\n",
        "import importlib\nm = importlib.import_module(name)\ngetattr(m, 'kill')(1, 9)\n",
        "import os\nos.system('git config user.name changed')\n",
        "import subprocess\nsubprocess.run(['git', 'config', 'core.hooksPath', 'hooks'])\n",
        "import os\nos.system('pkill gdm')\n",
    ] {
        assert!(past_symbols(source), "{source}");
    }
}
