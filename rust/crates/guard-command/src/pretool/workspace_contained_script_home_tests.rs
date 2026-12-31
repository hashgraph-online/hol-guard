use super::home_tool_script_within;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Home {
    root: PathBuf,
}

impl Home {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/home-tool-script-unit")
            .join(format!(
                "run-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        std::fs::create_dir_all(root.join("home/projects/app")).unwrap();
        Self {
            root: root.canonicalize().unwrap(),
        }
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    fn workspace(&self) -> PathBuf {
        self.home().join("projects/app")
    }

    fn write(&self, relative: &str) -> PathBuf {
        let path = self.home().join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "print(1)\n").unwrap();
        path
    }

    fn grant(&self, path: &Path) -> Option<PathBuf> {
        home_tool_script_within(path.to_str().unwrap(), &self.workspace(), &[self.home()])
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn a_skill_script_in_a_home_tool_folder_is_granted() {
    let home = Home::new();
    for relative in [
        ".agents/skills/release-check/scripts/check.py",
        ".claude/skills/notes/scripts/render.mjs",
        ".toolkit/scripts/run.sh",
    ] {
        let script = home.write(relative);
        assert_eq!(home.grant(&script), Some(script.clone()), "{relative}");
    }
}

#[test]
fn stores_deeper_hidden_names_and_hidden_files_keep_their_review() {
    let home = Home::new();
    for relative in [
        ".ssh/tool.py",
        ".aws/cli/run.py",
        ".gnupg/agent.py",
        ".config/gh/hosts.py",
        ".agents/skills/x/.cache/run.py",
        ".agents/skills/x/.run.py",
        ".agents/skills/credentials/run.py",
        "projects/.tools/run.py",
    ] {
        let script = home.write(relative);
        assert_eq!(home.grant(&script), None, "{relative}");
    }
}

#[test]
fn links_directories_and_paths_outside_home_are_refused() {
    let home = Home::new();
    let real = home.write(".agents/skills/x/run.py");
    let link = home.home().join(".agents/skills/x/link.py");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let linked_folder = home.home().join(".agents/skills/alias");
    std::os::unix::fs::symlink(real.parent().unwrap(), &linked_folder).unwrap();
    let directory = home.home().join(".agents/skills/x/dir.py");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::create_dir_all(home.root.join("other/.tools")).unwrap();
    let outside = home.root.join("other/.tools/run.py");
    std::fs::write(&outside, "print(1)\n").unwrap();
    for path in [link, linked_folder.join("run.py"), directory, outside] {
        assert_eq!(home.grant(&path), None, "{}", path.display());
    }
    let dotted = format!("{}/.agents/skills/x/../x/run.py", home.home().display());
    assert_eq!(
        home_tool_script_within(&dotted, &home.workspace(), &[home.home()]),
        None
    );
}

#[test]
fn a_root_level_home_opens_nothing() {
    let home = Home::new();
    let script = home.write(".agents/skills/x/run.py");
    assert_eq!(
        home_tool_script_within(
            script.to_str().unwrap(),
            &home.workspace(),
            &[PathBuf::from("/")]
        ),
        None
    );
}

/// A resident runtime decides with its own `HOME`, so the session's home comes
/// from the hook context, and only while that decision runs.
#[test]
fn the_session_home_from_the_hook_context_finds_its_skill_scripts() {
    let home = Home::new();
    let script = home.write(".agents/skills/review-loop/scripts/check.py");
    let operand = script.to_str().unwrap();
    let workspace = home.workspace();
    assert_eq!(super::home_tool_script(operand, &workspace), None);
    {
        let _entered = super::SessionHome::enter(home.home().to_str());
        assert_eq!(
            super::home_tool_script(operand, &workspace),
            Some(script.clone())
        );
        // A relative home names nothing.
        let _relative = super::SessionHome::enter(Some("home"));
        assert_eq!(super::home_tool_script(operand, &workspace), None);
    }
    assert_eq!(super::home_tool_script(operand, &workspace), None);
}

#[test]
fn a_process_home_inside_a_tool_folder_does_not_hide_the_account_home() {
    let home = Home::new();
    let script = home.write(".toolkit/scripts/run.py");
    let nested = home.home().join(".toolkit");
    assert_eq!(
        home_tool_script_within(
            script.to_str().unwrap(),
            &home.workspace(),
            &[nested, home.home()]
        ),
        Some(script)
    );
}

/// The text a tool left in its cache may be read; a script there may not run.
#[test]
fn a_script_in_a_tool_cache_folder_is_not_granted() {
    let home = Home::new();
    for relative in [
        ".cache/release-check/run.sh",
        ".cache/release-check/check.py",
        ".cache/release-check/steps/render.js",
    ] {
        let script = home.write(relative);
        assert_eq!(home.grant(&script), None, "{relative}");
        assert!(
            crate::pretool::read_paths::hidden_listing::resolved_home_hidden_content_read(
                &script,
                home.home().to_str(),
            ),
            "{relative} may be read"
        );
    }
}
