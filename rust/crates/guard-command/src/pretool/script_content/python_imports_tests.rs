use super::python_imports;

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
