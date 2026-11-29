//! On a real Windows host a quoted bracketed folder name is entered literally
//! unless PowerShell could read the class as a wildcard that names a sibling.

use crate::CommandModelRequestV1;

fn spelled(path: &std::path::Path) -> String {
    std::fs::canonicalize(path)
        .unwrap()
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_owned()
}

fn minimum_action(command: &str, home: &str, cwd: &str) -> String {
    let request = CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    };
    crate::pretool::evaluate_pre_tool_with_context(&request, Some(home), Some(cwd))
        .unwrap()
        .minimum_action
}

#[test]
fn a_quoted_route_folder_is_entered_when_no_sibling_matches_its_class() {
    let root = std::env::temp_dir().join(format!("guard-bracket-windows-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let route = root.join("home/site/app/items/[slug]");
    std::fs::create_dir_all(&route).unwrap();
    std::fs::create_dir_all(root.join("home/site/.git")).unwrap();
    std::fs::write(route.join("page.tsx"), "export default 1;\n").unwrap();
    let (home, site) = (
        spelled(&root.join("home")),
        spelled(&root.join("home/site")),
    );
    let command = r#"cd "app/items/[slug]" && grep -n "export" page.tsx"#;
    let without_sibling = minimum_action(command, &home, &site);
    // `Set-Location` reads `[slug]` as a class: a folder named `s` matches it.
    std::fs::create_dir_all(root.join("home/site/app/items/s")).unwrap();
    let with_sibling = minimum_action(command, &home, &site);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(without_sibling, "allow");
    assert_ne!(with_sibling, "allow");
}
