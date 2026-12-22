use super::{keeps_review, program_keeps_review};
use crate::pretool::PathContext;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A repository with aliases for an add, under its own home folder.
struct Fixture {
    home: PathBuf,
    repository: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let home = std::env::temp_dir().join(format!("guard-wt-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let repository = home.join("project");
        fs::create_dir_all(&repository).unwrap();
        let home = home.canonicalize().unwrap();
        let repository = repository.canonicalize().unwrap();
        fs::write(home.join(".gitconfig"), "[alias]\n\tgw = worktree add\n").unwrap();
        let fixture = Self { home, repository };
        fixture.git(&["init", "--quiet"]);
        fixture.git(&["config", "alias.wa", "worktree add"]);
        fixture.git(&["config", "alias.wt", "worktree"]);
        fixture.git(&["config", "alias.again", "wa"]);
        fixture.git(&["config", "alias.sh", "!git worktree add"]);
        fixture.git(&["config", "alias.st", "status"]);
        fixture
    }

    fn git(&self, arguments: &[&str]) {
        let status = Command::new("git")
            .args(arguments)
            .current_dir(&self.repository)
            .env("HOME", &self.home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .unwrap();
        assert!(status.success(), "{arguments:?}");
    }

    fn add_hook(&self) {
        let hook = self.repository.join(".git/hooks/post-checkout");
        fs::create_dir_all(hook.parent().unwrap()).unwrap();
        fs::write(&hook, "#!/bin/sh\ntouch ran\n").unwrap();
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn judge(&self, command: &str, program: bool) -> bool {
        let model = crate::parse_command(&crate::CommandModelRequestV1 {
            command: command.to_owned(),
            dialect: "posix".into(),
            transport: "shell_string".into(),
            extraction_provenance: "pre-tool-generic".into(),
        })
        .unwrap();
        let environment = guard_contracts::GuardExecutionEnvironmentV1 {
            path: std::env::var("PATH").unwrap(),
            environment_names: vec![
                "HOME".to_owned(),
                "PATH".to_owned(),
                "GIT_CONFIG_NOSYSTEM".to_owned(),
            ],
            environment_digest: "0".repeat(64),
            home: Some(self.home.to_string_lossy().into_owned()),
            git_pager_disabled: false,
            pager_disabled: false,
            xdg_config_home: None,
            git_config_no_system: true,
            ..Default::default()
        };
        let context = PathContext::for_session(self.home.to_str(), self.repository.to_str(), None);
        if program {
            return program_keeps_review(&model, context, Some(&environment));
        }
        keeps_review(&model, Some(command), context, Some(&environment))
    }

    fn keeps(&self, command: &str) -> bool {
        self.judge(command, false)
    }

    fn program_keeps(&self, command: &str) -> bool {
        self.judge(command, true)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all::<&Path>(&self.home);
    }
}

fn assert_all(fixture: &Fixture, expected: bool, commands: &[&str]) {
    for command in commands {
        assert_eq!(fixture.keeps(command), expected, "{command}");
    }
}

/// Every spelling of an add, run where a `post-checkout` hook would start.
const ADDS: [&str; 20] = [
    "git worktree add ../lane",
    "sh -c 'git worktree  add ../lane'",
    "sh -c 'git worktree \"add\" ../lane'",
    "python3 -c 'subprocess.run([\"git\",\"worktree\",\"add\",\"../lane\"])'",
    "env git worktree add ../lane",
    "git -C . worktree add ../lane",
    "git -c core.quotepath=off worktree add ../lane",
    "git wa ../lane",
    "git wt add ../lane",
    "git again ../lane",
    "git sh ../lane",
    "git gw ../lane",
    "git --namespace n wa ../lane",
    "git --attr-source HEAD wa ../lane",
    "git -c alias.w=worktree w add ../lane",
    "git -c 'alias.w=worktree add' w ../lane",
    "git --config-env alias.w=TEXT w add ../lane",
    "git --config-env=alias.w=TEXT w add ../lane",
    "GIT_CONFIG_COUNT=1 git w add ../lane",
    "export GIT_CONFIG_COUNT=1; git w add ../lane",
];

#[test]
fn every_spelling_of_an_add_keeps_its_review_beside_a_hook() {
    let fixture = Fixture::new("hooked");
    fixture.add_hook();
    assert_all(&fixture, true, &ADDS);
    assert_all(
        &fixture,
        false,
        &[
            "git worktree list",
            "git st",
            "git --namespace n status",
            "git -c color.ui=never status",
            "GIT_CONFIG_NOSYSTEM=1 git status",
            "git status --short",
            "grep -rn 'worktree add' docs",
        ],
    );
}

#[test]
fn a_subcommand_still_to_be_expanded_keeps_its_review() {
    let fixture = Fixture::new("expanded");
    assert_all(
        &fixture,
        true,
        &[
            "git $W add ../lane",
            "git ${W} add ../lane",
            "git \"$W\" add ../lane",
            "W=worktree; git $W add ../lane",
            "git -C . ${W} add ../lane",
            "git --namespace n $W add ../lane",
            "git `echo worktree` add ../lane",
            // The parser splits none of this into commands.
            "cat <<E\nnote\nE\ngit $W add ../lane",
        ],
    );
    assert_all(
        &fixture,
        false,
        &["git -C \"$PWD\" status --short", "echo \"git $W\""],
    );
}

#[test]
fn a_hook_set_in_configuration_keeps_the_review() {
    let fixture = Fixture::new("configured");
    fixture.git(&["config", "hook.setup.event", "post-checkout"]);
    fixture.git(&["config", "hook.setup.command", "true"]);
    assert_all(&fixture, true, &["git worktree add ../lane"]);
}

#[test]
fn a_plain_add_with_no_hook_goes_to_the_sandbox() {
    let fixture = Fixture::new("quiet");
    assert_all(
        &fixture,
        false,
        &[
            "git worktree add ../lane",
            "git status --short && git worktree add ../lane",
            "git worktree add ../lane 2>/dev/null; git worktree list",
        ],
    );
}

#[test]
fn a_command_that_could_change_what_was_read_keeps_its_review() {
    let fixture = Fixture::new("set-up");
    assert_all(
        &fixture,
        true,
        &[
            "cp h .git/hooks/post-checkout && git worktree add ../lane",
            "git config core.hooksPath /x && git worktree add ../lane",
            "echo x > .git/hooks/post-checkout && git worktree add ../lane",
            "git worktree add ../lane > .git/hooks/post-checkout",
            "echo $(cp h .git/hooks/post-checkout) && git worktree add ../lane",
            "cd . && git worktree add ../lane",
            "GIT_DIR=other git worktree add ../lane",
            "GIT_CONFIG_COUNT=1 git worktree add ../lane",
            "HOME=other git worktree add ../lane",
        ],
    );
}

/// An add an inline program spells keeps its review like a typed one, and the
/// check the routes that need no switch use sees it once a hook would run.
#[test]
fn an_add_inside_a_program_is_held_for_the_hook() {
    let command =
        r#"python3 -c 'import subprocess; subprocess.run(["git","worktree","add","../lane"])'"#;
    let fixture = Fixture::new("program");
    assert!(!fixture.program_keeps(command));
    fixture.add_hook();
    assert!(fixture.program_keeps(command));
    assert!(fixture.keeps(command));
    assert!(!fixture.program_keeps("python3 -c 'print(1)'"));
    assert!(!fixture.keeps("python3 -c 'print(1)'"));
}
