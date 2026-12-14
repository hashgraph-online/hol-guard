//! On Windows a name holding `*` or `?` cannot exist, so a size summary of a
//! glob that matches files is proven from what the pattern matches.

use crate::CommandModelRequestV1;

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
fn a_size_summary_of_a_glob_that_matches_files_is_read_only() {
    let root = std::env::temp_dir().join(format!("guard-du-windows-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let site = root.join("home/site");
    std::fs::create_dir_all(site.join("src")).unwrap();
    std::fs::create_dir_all(site.join(".git")).unwrap();
    std::fs::write(site.join("src/one.ts"), "export const one = 1;\n").unwrap();
    std::fs::write(site.join("src/two.ts"), "export const two = 2;\n").unwrap();
    let spelled = |path: &std::path::Path| {
        std::fs::canonicalize(path)
            .unwrap()
            .to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_owned()
    };
    let (home, cwd) = (spelled(&root.join("home")), spelled(&site));
    let relative = minimum_action("du -sh src/*", &home, &cwd);
    let extension = minimum_action("du -sh src/*.ts", &home, &cwd);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(relative, "allow");
    assert_eq!(extension, "allow");
}
