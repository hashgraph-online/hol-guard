use super::{python_reaches_host_beyond_library_text, Graph};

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
