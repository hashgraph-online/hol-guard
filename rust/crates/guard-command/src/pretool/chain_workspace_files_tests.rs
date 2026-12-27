fn model(command: &str) -> crate::CanonicalCommandV1 {
    crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "test".to_owned(),
    })
    .unwrap()
}

/// A real project folder with a `docs` folder and, on Unix, a link that leads
/// out of it.
struct Project(std::path::PathBuf);

impl Project {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("guard-files-{name}-{}", std::process::id()));
        std::fs::create_dir_all(root.join("app/docs")).unwrap();
        std::fs::create_dir_all(root.join("apps")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("apps"), root.join("app/out")).unwrap();
        Self(root)
    }

    fn cwd(&self) -> String {
        self.0.join("app").to_str().unwrap().to_owned()
    }

    fn spelled(&self, command: &str) -> String {
        command.replace("/srv", self.0.to_str().unwrap())
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn context(cwd: &str) -> crate::pretool::PathContext<'_> {
    crate::pretool::PathContext {
        cwd: Some(cwd),
        ..Default::default()
    }
}

#[test]
fn plain_copies_share_a_chain_with_steps_that_only_print() {
    let project = Project::new("copies");
    let cwd = project.cwd();
    for (command, shared) in [
        ("cp a.md docs/b.md && echo ok", true),
        ("echo ok; cp -p a.md b.md; stat b.md", true),
        ("cp a.md b.md && cp a.md c.md", true),
        ("cp a.md b.md; gh pr view 7", true),
        ("cp a.md /srv/app/b.md && echo ok", true),
        ("cp a.md /srv/apps/b.md && echo ok", false),
        ("cp a.md ../b.md && echo ok", false),
        ("cp a.md docs/b.md 2>&1 && echo ok", true),
        ("cp a.md ../b.md 2>&1 && echo ok", false),
        ("cp a.md /srv/apps/b.md 2>&1 && echo ok", false),
        // The pattern was read before an earlier step added a file.
        ("cp src/*.md docs/ && ls docs", true),
        ("touch src/new.md; cp src/*.md docs/", false),
        ("cp a.md src/new.md && cp src/*.md docs/", false),
        ("cp a.md ~/b.md && echo ok", false),
        ("cp a.md b.md | cat", false),
        ("cat b.md | cp a.md b.md", false),
        ("cp a.md b.md; cat b.md | head -3", true),
        ("cp a.md b.md", false),
        ("cp ~/.tool/guide.md b.md && ls", false),
        ("cp $HOME/.tool/guide.md b.md && ls", false),
        ("cp ~/notes/guide.md b.md && ls", true),
        ("cp -r docs copied && echo ok", false),
        ("cp -a docs copied && echo ok", false),
        ("cp -P link b.md && echo ok", false),
        ("cp --recursive docs copied && echo ok", false),
        ("cp a.md b.md && sed -i s/a/b/ b.md", false),
        ("cp a.md b.md && rm a.md", false),
        ("cp a.sh b.sh && sh b.sh", false),
        ("cp a.md b.md; gh pr merge 7", false),
        ("PATH=. cp a.md b.md && echo ok", false),
    ] {
        assert_eq!(
            super::copies_beside_reads(&model(&project.spelled(command)), context(&cwd)),
            shared,
            "{command}"
        );
    }
}

#[test]
fn a_move_must_be_the_only_file_step() {
    let project = Project::new("moves");
    let cwd = project.cwd();
    for (command, index, lone) in [
        ("mv a.md b.md && echo ok", 0, true),
        ("ls docs; mv a.md b.md; ls docs", 1, true),
        ("mv a.md b.md && cp c.md b.md", 0, false),
        ("mv a.md /srv/b.md && echo ok", 0, false),
        ("mv -v a.md b.md | cat", 0, false),
        ("mv ~/.tool/guide.md b.md && echo ok", 0, false),
        ("mv a.md b.md; mv c.md b.md", 0, false),
        ("mv a.md b.md; mv a.md b.md", 0, false),
        ("mv a.md b.md && touch a.md", 0, false),
        ("mv a.md b.md && python3 b.md", 0, false),
        // Asked about the step that prints, not the move.
        ("mv a.md b.md && echo ok", 1, false),
    ] {
        let model = model(&project.spelled(command));
        assert_eq!(
            super::lone_file_step(&model, &model.segments[index], context(&cwd)),
            lone,
            "{command}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_folder_that_leads_out_of_the_project_is_not_the_project() {
    let project = Project::new("links");
    let cwd = project.cwd();
    for command in [
        "cp a.md out/b.md && echo ok",
        "cp a.md out/ && echo ok",
        "cp a.md out && echo ok",
        "cp a.md out/new/b.md && echo ok",
        "cp a.md /srv/app/out/b.md && echo ok",
    ] {
        let model = model(&project.spelled(command));
        assert!(
            !super::copies_beside_reads(&model, context(&cwd)),
            "{command}"
        );
    }
    let model = model("mv a.md out/b.md && echo ok");
    assert!(!super::lone_file_step(
        &model,
        &model.segments[0],
        context(&cwd)
    ));
}

#[test]
fn a_move_is_the_same_step_without_its_joined_error_output() {
    let project = Project::new("merged");
    let cwd = project.cwd();
    let model = model("mv a.md docs/b.md 2>&1; ls docs");
    let peeled = crate::pretool::stderr_merge::without_stderr_merge(&model.segments[0]).unwrap();
    assert!(super::lone_file_step(&model, &peeled, context(&cwd)));
}

#[test]
fn a_step_that_changes_a_file_is_not_a_read() {
    for (command, reads) in [
        ("ls docs", true),
        ("cat a.md 2>&1", true),
        ("cat a.md 2>/dev/null", true),
        ("sed -n 1,3p a.md", true),
        ("awk '{print $1}' a.md", true),
        ("sed -i s/a/b/ a.md", false),
        ("sed -i '' s/a/b/ a.md", false),
        ("sed -i.bak s/a/b/ a.md", false),
        ("sed --in-place s/a/b/ a.md", false),
        ("perl -pi -e s/a/b/ a.md", false),
        ("cp a.md b.md", false),
        ("touch a.md", false),
        ("python3 a.py", false),
    ] {
        assert_eq!(
            super::only_reads(&model(command).segments[0]),
            reads,
            "{command}"
        );
    }
}
