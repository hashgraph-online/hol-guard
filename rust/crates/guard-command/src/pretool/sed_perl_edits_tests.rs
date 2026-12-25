use super::{inert_perl_substitution, perl_in_place_targets, safe_perl_in_place_segment};
use crate::pretool::PathContext;
use std::path::{Path, PathBuf};

fn words(command: &str) -> Vec<String> {
    command.split(' ').map(str::to_owned).collect()
}

fn model(command: &str) -> crate::CanonicalCommandV1 {
    crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    })
    .unwrap()
}

struct Layout {
    _root: PathBuf,
    home: String,
    workspace: String,
}

fn write(path: &Path, contents: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, contents).unwrap();
}

fn layout(name: &str) -> Layout {
    let root = std::env::temp_dir().join(format!("guard-perl-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    let workspace = home.join("app-portal");
    write(&workspace.join("docs/release-notes.md"), "Draft\n");
    write(&workspace.join("src/settings.ts"), "retryLimit: 3\n");
    write(&workspace.join("AGENTS.md"), "# agents\n");
    write(&workspace.join(".github/workflows/ci.yml"), "on: push\n");
    write(&workspace.join("tools/deploy.ps1"), "Write-Host deploy\n");
    write(&home.join("notes.txt"), "Draft\n");
    let canonical = |path: PathBuf| {
        crate::runtime_read_paths::canonicalize_text(&path)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned()
    };
    Layout {
        home: canonical(home),
        workspace: canonical(workspace),
        _root: root,
    }
}

fn proven(layout: &Layout, command: &str) -> bool {
    let model = model(command);
    let context = PathContext {
        home_dir: Some(layout.home.as_str()),
        cwd: Some(layout.workspace.as_str()),
        perl_environment_inert: true,
        ..PathContext::default()
    };
    model.confidence == "exact"
        && model
            .segments
            .iter()
            .any(|segment| safe_perl_in_place_segment(&model, segment, context))
}

#[test]
fn literal_substitutions_are_inert() {
    for script in [
        "s/Draft/Final/",
        "s|retryLimit: 3|retryLimit: 5|",
        "s#a.b#c#g",
        r"s/a\/b/c\.d/",
        "s/[A-Z]+/x/g",
    ] {
        assert!(inert_perl_substitution(script), "{script}");
    }
}

#[test]
fn code_and_interpolation_stay_reviewed() {
    for script in [
        "s/a/b/e",
        "s/a/b/ee",
        "s/a/b/gi",
        "s/a/$ENV{HOME}/",
        "s/a/@{[ `id` ]}/",
        "s/(?{ system 1 })a/b/",
        "s/(??{ 1 })/b/",
        "s/a/$1/",
        r"s/a/\N{U+41}/",
        r"s/\p{IsX}/b/",
        "s/a/b/; print 1",
        "s'a'b'",
        "s{a}{b}",
        "y/a/b/",
        "s/a/b",
        "s/a\n/b/",
    ] {
        assert!(!inert_perl_substitution(script), "{script}");
    }
}

#[test]
fn only_plain_in_place_switches_are_read() {
    for command in [
        "-pi -e s/a/b/ f",
        "-p -i -e s/a/b/ f",
        "-i -p -e s/a/b/ f",
        "-i -pe s/a/b/ f",
    ] {
        assert_eq!(
            perl_in_place_targets(&words(command)).map(<[String]>::len),
            Some(1),
            "{command}"
        );
    }
    for command in [
        "-pie s/a/b/ f",
        "-pi.bak -e s/a/b/ f",
        "-i.bak -pe s/a/b/ f",
        "-0pi -e s/a/b/ f",
        "-lpi -e s/a/b/ f",
        "-Mstrict -pi -e s/a/b/ f",
        "-I lib -pi -e s/a/b/ f",
        "-ni -e s/a/b/ f",
        "-pi -e s/a/b/",
        "-pi -e s/a/b/ -x",
        "-e s/a/b/ -pi f",
    ] {
        assert!(
            perl_in_place_targets(&words(command)).is_none(),
            "{command}"
        );
    }
}

#[test]
fn ordinary_workspace_files_are_proven() {
    let layout = layout("ordinary");
    for command in [
        "perl -pi -e 's/Draft/Final/' docs/release-notes.md",
        "perl -i -pe 's|retryLimit: 3|retryLimit: 5|' src/settings.ts",
        &format!(
            "perl -pi -e 's/Draft/Final/' {}/docs/release-notes.md",
            crate::test_shell_paths::shell_word(layout.workspace.as_ref())
        ),
    ] {
        assert!(proven(&layout, command), "{command}");
    }
}

#[test]
fn protected_or_outside_targets_stay_reviewed() {
    let layout = layout("protected");
    for command in [
        "perl -pi -e 's/a/b/' AGENTS.md".to_owned(),
        "perl -pi -e 's/a/b/' .github/workflows/ci.yml".to_owned(),
        "perl -pi -e 's/a/b/' missing.ts".to_owned(),
        "perl -pi -e 's/a/b/' ../notes.txt".to_owned(),
        format!("perl -pi -e 's/a/b/' {}/notes.txt", layout.home),
        "cd docs && perl -pi -e 's/a/b/' release-notes.md".to_owned(),
        "perl -pi -e \"s/a/$HOME/\" docs/release-notes.md".to_owned(),
        "PERL5OPT=-Mx perl -pi -e 's/a/b/' docs/release-notes.md".to_owned(),
    ] {
        assert!(!proven(&layout, &command), "{command}");
    }
}

#[test]
fn an_inherited_perl_variable_keeps_the_review() {
    let layout = layout("inherited");
    let command = "perl -pi -e 's/Draft/Final/' docs/release-notes.md";
    let model = model(command);
    let context = PathContext {
        home_dir: Some(layout.home.as_str()),
        cwd: Some(layout.workspace.as_str()),
        perl_environment_inert: false,
        ..PathContext::default()
    };
    assert!(!model
        .segments
        .iter()
        .any(|segment| safe_perl_in_place_segment(&model, segment, context)));
}

#[test]
fn every_perl_variable_counts() {
    for name in [
        "PERL5OPT", "PERL5LIB", "PERLLIB", "PERL5DB", "PERLIO", "perl5opt",
    ] {
        assert!(super::perl_variable(name), "{name}");
    }
    for name in ["PER", "PATH", "SUPERLIB"] {
        assert!(!super::perl_variable(name), "{name}");
    }
}
