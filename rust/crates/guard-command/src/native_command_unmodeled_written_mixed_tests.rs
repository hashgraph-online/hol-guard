//! A written script beside a named one reaches review; whatever blocks one of
//! the two launches alone still blocks the pair.
use super::super::super::expansion_tests::decision_at;
use super::super::super::tests::{controls, github};
use super::super::super::CompiledNativeCommandControls;

const FAILED: &str = "native_command_extension_evaluation_failed";
const DIR: &str = "/tmp/hg-written-mixed-absent";

/// A project that holds the scripts the commands name, so a refusal is about
/// the command and never about a file that is not there.
struct Project(tempfile::TempDir);

impl Project {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("tools")).unwrap();
        std::fs::write(root.path().join("tools/check.py"), "print(2)\n").unwrap();
        std::fs::write(root.path().join("tools/run.sh"), "echo hi\n").unwrap();
        std::fs::write(root.path().join("one.py"), "print(3)\n").unwrap();
        Self(root)
    }

    fn decision(
        &self,
        controls: &CompiledNativeCommandControls,
        command: &str,
    ) -> (String, String) {
        let root = std::fs::canonicalize(self.0.path()).unwrap();
        decision_at(controls, &root, &root, command, &[])
    }
}

fn written(name: &str) -> String {
    format!("cat > {DIR}/{name} <<'PY'\nprint(1)\nPY\n")
}

#[test]
fn a_written_script_beside_a_named_one_reaches_review() {
    let project = Project::new();
    let controls = controls(serde_json::json!([]), false);
    let one = written("one.py");
    for command in [
        format!("{one}python3 {DIR}/one.py; python3 tools/check.py x"),
        format!("{one}python3 {DIR}/one.py && python3 tools/check.py x"),
        format!(
            "{one}timeout 60 python3 {DIR}/one.py a.json 2>&1 | tail -3\npython3 tools/check.py x"
        ),
        format!(
            "D={DIR}\ncat > $D/one.py <<'PY'\nprint(1)\nPY\npython3 $D/one.py; bash tools/run.sh"
        ),
        format!("{one}for f in a b; do python3 {DIR}/one.py $f; done; python3 tools/check.py x"),
        format!("{one}for f in a b; do python3 {DIR}/one.py $f > {DIR}/o.log 2>&1; done"),
    ] {
        let (action, code) = project.decision(&controls, &command);
        assert_eq!(
            (action.as_str(), code.as_str()),
            ("review", "native_command_review_required"),
            "{command}"
        );
    }
}

/// Each program of the stop cases below runs on its own, so what stops them is
/// the way they stand together.
#[test]
fn the_project_script_alone_is_no_reason_to_block() {
    let project = Project::new();
    let controls = controls(serde_json::json!([]), false);
    for command in [
        "python3 tools/check.py".to_owned(),
        format!("{}python3 {DIR}/one.py", written("one.py")),
    ] {
        let (action, code) = project.decision(&controls, &command);
        assert_ne!(action, "block", "{command}: {code}");
    }
}

#[test]
fn what_blocks_either_launch_alone_blocks_the_pair() {
    let project = Project::new();
    let controls = controls(serde_json::json!([]), false);
    let one = written("one.py");
    let two = written("two.py");
    for command in [
        // Another program stands between the write and the launch.
        format!("{one}cp other.py {DIR}/one.py\npython3 {DIR}/one.py; python3 tools/check.py"),
        format!("{one}python3 tools/check.py; python3 {DIR}/one.py"),
        // The first written script could rewrite the second.
        format!("{one}{two}python3 {DIR}/one.py; python3 {DIR}/two.py; python3 tools/check.py"),
        // The other script is written here too, by another spelling or program.
        format!("{one}python3 {DIR}/one.py > tools/check.py; python3 tools/check.py"),
        format!(
            "{one}python3 {DIR}/one.py; cp {DIR}/one.py tools/check.py; python3 tools/check.py"
        ),
        format!("{one}python3 {DIR}/one.py; cd {DIR}; python3 one.py"),
        // The other program is not named by the text.
        format!("{one}python3 {DIR}/one.py; python3 \"$X\""),
        format!("{one}python3 {DIR}/one.py; cat x | bash"),
        // A loop whose output lands where the script stands.
        format!("{one}for f in a b; do python3 {DIR}/one.py $f > {DIR}/one.py; done"),
        format!("{one}for f in a b; do python3 {DIR}/one.py $f > {DIR}/lib.py; done"),
    ] {
        let (action, code) = project.decision(&controls, &command);
        assert_eq!(
            (action.as_str(), code.as_str()),
            ("block", FAILED),
            "{command}"
        );
    }
}

#[test]
fn a_disabled_program_still_blocks_the_pair() {
    let project = Project::new();
    let controls = controls(github("disabled", None), false);
    let command = format!(
        "{}python3 {DIR}/one.py; python3 tools/check.py",
        written("one.py")
    );
    let (action, code) = project.decision(&controls, &command);
    assert_eq!(action, "block", "{command}: {code}");
}

#[cfg(unix)]
#[test]
fn a_log_that_is_a_link_may_lead_back_to_the_script() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().to_str().unwrap();
    std::os::unix::fs::symlink(root.path().join("one.py"), root.path().join("o.log")).unwrap();
    let words = |log: &str| {
        format!("python3 {dir}/one.py a > {dir}/{log}")
            .split(' ')
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let script = format!("{dir}/one.py");
    assert!(super::launch::prints_to_a_log(&words("fresh.log"), &script));
    assert!(!super::launch::prints_to_a_log(&words("o.log"), &script));
}
