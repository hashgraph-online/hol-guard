//! GSB-T106: the effect classes `command explain` reports for enforced mode.

use super::*;

fn reach(command: &str) -> Value {
    command_effect_reach(command)
}

fn classes(report: &Value) -> Vec<String> {
    report["classes"]
        .as_array()
        .expect("classes")
        .iter()
        .map(|entry| entry["class"].as_str().expect("class").to_owned())
        .collect()
}

#[test]
fn a_local_command_reaches_no_class() {
    for command in [
        "ls -la",
        "rg needle src | head -5",
        "git status && git diff",
        "FOO=1 cat notes.md",
    ] {
        let report = reach(command);
        assert_eq!(classes(&report), Vec::<String>::new(), "{command}");
        assert_eq!(report["per_request"], false, "{command}");
        assert_eq!(report["mode"], "enforced");
    }
}

#[test]
fn a_push_reaches_every_push_class_with_its_registry_tier() {
    let report = reach("git -C app push --force origin main");
    let found = classes(&report);
    assert!(found.contains(&"git.push.routine".to_owned()));
    assert!(found.contains(&"git.push.force".to_owned()));
    assert!(found.contains(&"git.push.known-secret".to_owned()));
    assert!(
        found.iter().all(|id| id.starts_with("git.push.")),
        "{found:?}"
    );
    let tiers: Vec<(&str, &str)> = report["classes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["class"].as_str().unwrap(), e["tier"].as_str().unwrap()))
        .collect();
    assert!(tiers.contains(&("git.push.routine", "routine-crossing")));
    assert!(tiers.contains(&("git.push.force", "held-crossing")));
    assert!(tiers.contains(&("git.push.known-secret", "denied")));
    assert_eq!(report["programs"][0]["program"], "git");
}

#[test]
fn each_known_program_reaches_its_area() {
    let cases: &[(&str, &str)] = &[
        ("git fetch origin", "git.fetch.pinned"),
        (
            "git clone https://example.test/repo.git",
            "git.fetch.unpinned",
        ),
        ("gh pr merge 12", "code-host.api.held"),
        ("npm install", "package.install.fetch"),
        ("cargo publish", "package.publish.registry"),
        ("twine upload dist/*", "package.publish.registry"),
        ("curl -s https://example.test/notes", "web.read.bounded"),
        ("aws s3 rm s3://example-bucket/item", "cloud.delete.held"),
        ("psql -c 'select 1'", "database.change.held"),
    ];
    for (command, class) in cases {
        let report = reach(command);
        assert!(
            classes(&report).contains(&(*class).to_owned()),
            "{command}: {report}"
        );
        assert_eq!(report["per_request"], false, "{command}");
    }
    // A publish names the publish class only.
    assert_eq!(
        classes(&reach("npm publish")),
        vec!["package.publish.registry".to_owned()]
    );
}

#[test]
fn a_program_without_a_model_is_classified_per_request() {
    for command in [
        "python3 build.py",
        "./scripts/release.sh",
        "npm run deploy",
        "npx some-tool",
        "git -c alias.x='!sh' x",
        "git frobnicate",
        "bash -c 'git push'",
        "echo $(git push)",
        "cat `which git`",
        "sudo git push",
    ] {
        let report = reach(command);
        assert_eq!(report["per_request"], true, "{command}: {report}");
    }
}

#[test]
fn wrappers_and_assignments_name_the_program_they_run() {
    for command in [
        "env GIT_TRACE=1 git push",
        "GIT_TRACE=1 git push",
        "nohup nice -n 5 git push",
        "/usr/bin/git push",
    ] {
        let report = reach(command);
        assert!(
            classes(&report).contains(&"git.push.routine".to_owned()),
            "{command}"
        );
        assert_eq!(report["per_request"], false, "{command}");
    }
}

#[test]
fn a_chain_unions_its_segments() {
    let report = reach("git pull && npm ci && git push");
    let found = classes(&report);
    assert!(found.contains(&"git.fetch.pinned".to_owned()));
    assert!(found.contains(&"package.install.fetch".to_owned()));
    assert!(found.contains(&"git.push.routine".to_owned()));
    assert_eq!(report["programs"].as_array().unwrap().len(), 3);
}

#[test]
fn the_report_never_echoes_the_command_text() {
    let report =
        reach("curl -H 'Authorization: Bearer synthetic-token-value' https://example.test/x");
    let text = report.to_string();
    assert!(!text.contains("synthetic-token-value"));
    assert!(!text.contains("example.test"));
}

#[test]
fn every_reported_class_is_in_the_registry() {
    let registry = EffectRegistry::built_in();
    for command in [
        "gh repo clone x",
        "aws s3 ls",
        "mysql",
        "curl x",
        "git lfs push",
        "pip install x",
    ] {
        for id in classes(&reach(command)) {
            assert!(registry.get(&id).is_some(), "{command}: {id}");
        }
    }
}

#[test]
fn the_pack_tool_answers_a_reach_request() {
    let reply = crate::cloud_pack_cli::answer(br#"{"op":"reach","command":"git push"}"#);
    assert_eq!(reply["ok"], true, "{reply}");
    assert!(
        classes(&reply).contains(&"git.push.routine".to_owned()),
        "{reply}"
    );
    let refused = crate::cloud_pack_cli::answer(br#"{"op":"reach"}"#);
    assert_eq!(refused["ok"], false, "{refused}");
}

#[test]
fn a_local_program_that_starts_another_is_per_request() {
    for command in [
        "find . -exec curl https://example.test \\;",
        "find . -execdir sh -c 'id' {} +",
        "awk 'BEGIN { system(\"id\") }'",
        "awk '{ print | \"sh\" }' notes.md",
        "sed -e 's/a/b/e' notes.md",
        "sed 's/a/b/ew out.txt' notes.md",
        "sed '1e id' notes.md",
        "sed '/^x/,$e id' notes.md",
        "sed -f script.sed notes.md",
        "tar --to-command=sh -xf bundle.tar",
        "tar -xf backup.example.test:bundle.tar",
        "rg --pre ./decode needle",
        "sort --compress-program=gzip notes.md",
        "zip -TT ./check bundle.zip notes.md",
    ] {
        assert_eq!(reach(command)["per_request"], true, "{command}");
    }
    for command in [
        "find . -name '*.md' -print",
        "awk '{ print $1 }' notes.md",
        "sed -n 's/east/west/gp' notes.md",
        "sed -e 's/a/b/' -e '/^$/d' notes.md",
        "sed -n 's/east/west/gw changed.txt' notes.md",
        "sed '/e\\/x/d' notes.md",
        "tar -xf bundle.tar",
        "rg --hidden needle src",
    ] {
        let report = reach(command);
        assert_eq!(report["per_request"], false, "{command}");
        assert_eq!(classes(&report), Vec::<String>::new(), "{command}");
    }
}

#[test]
fn an_unmodeled_spelling_leaves_the_program_per_request() {
    for command in [
        // A project file named like a known program is not that program.
        "./cat notes.md",
        "tools/grep needle",
        // A wrapper option that is not modeled.
        "env -S 'cat notes.md'",
        // A manager option before the verb may take the next word.
        "npm --prefix app publish",
        "npm --prefix app run deploy",
        // Script files and attached or clustered launch options.
        "awk -f deploy.awk notes.md",
        "awk -fdeploy.awk notes.md",
        "tar -I/opt/compress -xf bundle.tar",
        "tar -cI/opt/compress -f bundle.tar src",
        "tar cIf ./compress bundle.tar src",
        "sed -e'e printf MARKER' notes.md",
        "sed -fscript.sed notes.md",
        "sed -nf script.sed notes.md",
        "sed '\\%x%e printf MARKER' notes.md",
        "sed '\\§x§e printf MARKER' notes.md",
        "sed --line-length 5 'e printf MARKER' notes.md",
        // Git verbs that run repository hooks, and the joined config form.
        "git --config-env=core.hooksPath=HOOKS commit -m note",
        "git commit -m note",
        "git checkout -b topic",
        "git merge topic",
        "git reset --hard HEAD~1",
    ] {
        assert_eq!(reach(command)["per_request"], true, "{command}");
    }
    for command in [
        "/usr/bin/cat notes.md",
        "env -i PATH=/usr/bin cat notes.md",
        "env -u HOME cat notes.md",
        "nice -n 5 cat notes.md",
        "exec -a label cat notes.md",
        "sed -n -e 's/a/b/p' notes.md",
        "sed -i.bak 's/a/b/' notes.md",
        "sed '\\%e%d' notes.md",
        // A delimiter wider than one byte is stepped past whole.
        "sed '\\§x§d' notes.md",
        "sed --line-length 5 's/a/b/' notes.md",
        "tar -czf bundle.tar src",
        "git status --short",
        "git -C sub diff --stat",
    ] {
        let report = reach(command);
        assert_eq!(report["per_request"], false, "{command}");
        assert_eq!(classes(&report), Vec::<String>::new(), "{command}");
    }
    let report = reach("npm publish --tag next");
    assert_eq!(report["per_request"], false);
    // A wrapper option's value is not the program.
    for command in [
        "env -u cat curl https://example.test",
        "env --unset=cat curl https://example.test",
        "exec -a cat curl https://example.test",
    ] {
        let found = classes(&reach(command));
        assert!(
            found.iter().any(|class| class.starts_with("web.read")),
            "{command}"
        );
    }
}
