//! The settings files of a manager that a saved approval is bound to.

use super::*;

fn digest(project: &Project, manager: &str) -> String {
    let workspace = text(&project.root.join("work"));
    project.context_of(manager, &workspace, &[]).digest
}

#[test]
fn a_settings_file_in_a_home_folder_is_bound() {
    for (index, (manager, variable, file)) in [
        ("yarn", "USERPROFILE", r"home\.yarnrc.yml"),
        ("yarn", "HOME", r"other\.yarnrc"),
        ("yarn", "HOME", r"other\.yarnrc.yml"),
        ("bun", "USERPROFILE", r"home\.bunfig.toml"),
        ("bun", "HOME", r"other\.bunfig.toml"),
        ("bunx", "XDG_CONFIG_HOME", r"other\.bunfig.toml"),
        ("pnpm", "LOCALAPPDATA", r"other\pnpm\config\rc"),
        ("pnpm", "LOCALAPPDATA", r"other\pnpm\config\auth.ini"),
        ("pnpm", "LOCALAPPDATA", r"other\pnpm\config\config.yaml"),
        ("pnpm", "XDG_CONFIG_HOME", r"other\pnpm\rc"),
        ("pnpm", "XDG_CONFIG_HOME", r"other\pnpm\config.yaml"),
        ("pnpm", "USERPROFILE", r"home\.config\pnpm\rc"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut project = Project::new(&format!("home{index}"));
        if variable != "USERPROFILE" {
            let folder = text(&project.root.join("other"));
            project.environment.insert(variable.to_owned(), folder);
        }
        let before = digest(&project, manager);
        assert_eq!(digest(&project, manager), before, "{manager} repeats");
        project.write(file, "registry=https://two.example/\n");
        assert_ne!(digest(&project, manager), before, "{manager} {file}");
    }
}

#[test]
fn a_renamed_yarn_file_is_bound_in_any_spelling_of_the_setting() {
    for (index, name) in ["YARN_RC_FILENAME", "yarn_rc_filename"].iter().enumerate() {
        for (place, file) in [r"home\.team.yml", r"work\.team.yml", ".team.yml"]
            .iter()
            .enumerate()
        {
            let mut project = Project::new(&format!("yarn{index}{place}"));
            project
                .environment
                .insert((*name).to_owned(), ".team.yml".to_owned());
            let before = digest(&project, "yarn");
            project.write(file, "npmRegistryServer: https://two.example/\n");
            assert_ne!(digest(&project, "yarn"), before, "{name} {file}");
        }
    }
}
