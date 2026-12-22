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

/// `cd sub && python3 -` imports from `sub`, where the scan does not look, so
/// a module it names is unread and the program keeps its review. One that
/// imports nothing has nothing unread, and without the `cd` the module is
/// found and read.
#[test]
fn an_import_after_a_directory_change_is_unread() {
    let root = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(root.path()).unwrap();
    let project = home.join("project");
    std::fs::create_dir_all(project.join("sub")).unwrap();
    std::fs::write(project.join("helper.py"), "X = 1\n").unwrap();
    let context = crate::pretool::PathContext {
        home_dir: home.to_str(),
        cwd: project.to_str(),
        ..crate::pretool::PathContext::default()
    };
    let held = |lead: &str, body: &str| {
        let command = format!("{lead}python3 - <<'EOF'\n{body}\nEOF");
        super::fed::text_needs_withheld(&command, context)
    };
    assert!(held("cd sub && ", "import helper"));
    assert!(held("cd sub && ", "x = 1; from helper import X"));
    assert!(held("pushd sub && ", "import helper"));
    assert!(held("cd sub && ", "__import__('helper')"));
    assert!(held(
        "cd sub && ",
        "import_module = __import__('importlib').import_module\nimport_module('helper')"
    ));
    assert!(!held("cd sub && ", "print(1)"));
    assert!(!held("cd sub && ", "print('import helper')"));
    assert!(!held("", "import helper"));
}

/// A `cd` into the directory the hook already runs in moves nothing, however
/// that directory is spelled, so the modules the program names are found and
/// read. What they do still counts, and any step after the `cd` could leave
/// again. The paths are written into the command as a POSIX shell reads them.
#[cfg(unix)]
#[test]
fn an_import_after_a_cd_into_the_same_directory_is_read() {
    let root = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(root.path()).unwrap();
    let project = home.join("project");
    std::fs::create_dir_all(project.join("sub")).unwrap();
    std::fs::write(project.join("helper.py"), "X = 1\n").unwrap();
    let reaching = "import urllib.request\nurllib.request.urlopen('https://example.com')\n";
    std::fs::write(project.join("reaching.py"), reaching).unwrap();
    let context = crate::pretool::PathContext {
        home_dir: home.to_str(),
        cwd: project.to_str(),
        ..crate::pretool::PathContext::default()
    };
    let held = |lead: &str, body: &str| {
        let command = format!("{lead}python3 - <<'EOF'\n{body}\nEOF");
        super::fed::text_needs_withheld(&command, context)
    };
    let own = project.to_str().unwrap();
    let mut spellings = vec![format!("cd '{own}' && "), format!("cd {own} && ")];
    // macOS spells its temporary folder with and without `/private`.
    if let Some(short) = own.strip_prefix("/private") {
        spellings.push(format!("cd '{short}' && "));
    }
    for lead in &spellings {
        assert!(!held(lead, "import json"), "{lead}");
        assert!(!held(lead, "import helper"), "{lead}");
        assert_eq!(
            held(lead, "import reaching"),
            held("", "import reaching"),
            "{lead}"
        );
    }
    assert!(held("", "import reaching"));
    for lead in [
        "command -v cd && ",
        "command -V cd && ",
        "command ls cd && ",
    ] {
        assert_eq!(held(lead, "import helper"), held("ls && ", "import helper"));
    }
    for lead in [
        format!("cd '{own}' && cd sub && "),
        format!("cd '{own}/sub' && "),
        format!("cd '{own}/sub/..' && "),
        format!("cd '{own}' && builtin cd sub && "),
        format!("cd '{own}' && command cd sub && "),
        format!("cd '{own}' && eval 'cd sub' && "),
        "builtin cd sub && ".to_owned(),
        format!("cd '{own}' && command -p -- cd sub && "),
        format!("cd '{own}' && command builtin cd sub && "),
        format!("ls && cd '{own}' && "),
        format!("pushd '{own}' && "),
        format!("X=1 cd '{own}' && "),
        "cd . && ".to_owned(),
    ] {
        assert!(held(&lead, "import helper"), "{lead}");
    }
}
