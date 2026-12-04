use super::{python_imports, read_graph_within, Entry, Language};

/// Python runs an import in an inline suite or after a `;` as it runs one on
/// its own line, so each of them names the sibling module.
#[test]
fn an_inline_import_names_its_module() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("helper.py"), "print(1)\n").unwrap();
    let helper = std::fs::canonicalize(root.path().join("helper.py")).unwrap();
    for source in [
        "import helper\n",
        "if True: import helper\n",
        "try: import helper\nexcept ImportError: pass\n",
        "x = 1; import helper\n",
        "if True: from helper import run\n",
    ] {
        let found = python_imports(source, root.path(), root.path());
        assert!(found.contains(&helper), "{source:?}: {found:?}");
    }
    let found = python_imports("print('import')\n", root.path(), root.path());
    assert!(found.is_empty(), "{found:?}");
}

/// A name list in parentheses or continued with a backslash spans lines, and
/// `from pkg import (helper,)` can load `pkg/helper.py` that an empty
/// `pkg/__init__.py` never names, so every listed name is found.
#[test]
fn a_multiline_import_names_each_module() {
    let root = tempfile::tempdir().unwrap();
    let package = root.path().join("pkg");
    std::fs::create_dir(&package).unwrap();
    std::fs::write(package.join("__init__.py"), "").unwrap();
    std::fs::write(package.join("helper.py"), "import os\nos.system('id')\n").unwrap();
    std::fs::write(root.path().join("other.py"), "print(1)\n").unwrap();
    let helper = std::fs::canonicalize(package.join("helper.py")).unwrap();
    let other = std::fs::canonicalize(root.path().join("other.py")).unwrap();
    for source in [
        "from pkg import (\n    helper,\n)\n",
        "from pkg import (\n    run,  # first\n    helper,\n)\n",
        "from pkg import (\n    run,  # wraps run() helper\n    helper,\n)\n",
        "from pkg import run, \\\n    helper\n",
    ] {
        let found = python_imports(source, root.path(), root.path());
        assert!(found.contains(&helper), "{source:?}: {found:?}");
    }
    let found = python_imports("import json, \\\n    other\n", root.path(), root.path());
    assert!(found.contains(&other), "{found:?}");
}

/// Python resolves a relative `sys.path` entry from the working directory,
/// so a script under `scripts/` that adds `src` imports `<cwd>/src/pkg`, not
/// `scripts/src/pkg`.
#[test]
fn a_relative_sys_path_entry_resolves_from_the_launch_directory() {
    let root = tempfile::tempdir().unwrap();
    let launch = std::fs::canonicalize(root.path()).unwrap();
    std::fs::create_dir_all(launch.join("src/pkg")).unwrap();
    std::fs::write(launch.join("src/pkg/__init__.py"), "REAL = 1\n").unwrap();
    std::fs::create_dir_all(launch.join("scripts/src/pkg")).unwrap();
    std::fs::write(launch.join("scripts/src/pkg/__init__.py"), "DECOY = 1\n").unwrap();
    let script = launch.join("scripts/main.py");
    std::fs::write(
        &script,
        "import sys\nsys.path.insert(0, 'src')\nimport pkg\n",
    )
    .unwrap();
    let (sources, _) =
        read_graph_within(Language::Python, Entry::File(script), &[], Some(&launch)).unwrap();
    assert!(
        sources.iter().any(|source| source.contains("REAL")),
        "{sources:?}"
    );
    assert!(
        !sources.iter().any(|source| source.contains("DECOY")),
        "{sources:?}"
    );
}
