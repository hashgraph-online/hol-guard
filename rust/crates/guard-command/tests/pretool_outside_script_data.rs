//! A scratch script outside the workspace that is handed a data file beside
//! it, as an argument, an option value or standard input, runs in the
//! workspace sandbox with read access to that file too. Hidden, linked,
//! secret-named and directory operands, operands before the script and
//! files the command also writes keep their review.
#![cfg(unix)]
use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use guard_contracts::PreToolResultV1;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const CONTAINED: &str = "native_workspace_containment_required";

struct Fixture {
    home: PathBuf,
    project: PathBuf,
    scratch: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/outside-script-data-tests")
            .join(format!(
                "run-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        let project = root.join("project");
        std::fs::create_dir_all(project.join(".git")).unwrap();
        std::fs::write(project.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
        std::fs::create_dir_all(root.join("scratch")).unwrap();
        let home = root.canonicalize().unwrap();
        let project = project.canonicalize().unwrap();
        let scratch = home.join("scratch");
        Self {
            home,
            project,
            scratch,
        }
    }

    fn write(&self, relative: &str, text: &str) -> PathBuf {
        let path = self.scratch.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        path
    }

    fn classify(&self, harness: &str, command: &str) -> PreToolResultV1 {
        evaluate_pre_tool_envelope_with_context(
            harness,
            "PreToolUse",
            &json!({"tool_name": "bash", "tool_input": {"command": command}}),
            Some(&controls()),
            None,
            self.home.to_str(),
            self.project.to_str(),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn controls() -> guard_command::native_command_controls::CompiledNativeCommandControls {
    let program = guard_command::native_command_program::packaged_command_program().unwrap();
    let mut binding: guard_contracts::NativeCommandControlBindingV1 =
        serde_json::from_value(json!({
            "schema": "guard.native-command-control-binding.v1",
            "program_digest": program.program_digest,
            "catalog_digest": program.catalog_digest,
            "trust_digest": program.trust_digest,
            "health": "protected",
            "revision": 1,
            "managed_revision": 0,
            "effective_digest": "",
            "layers": []
        }))
        .unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    guard_command::native_command_controls::CompiledNativeCommandControls::new(&binding).unwrap()
}

#[test]
fn a_scratch_script_reads_the_data_files_it_is_handed() {
    let fixture = Fixture::new();
    let python = fixture.write("check.py", "import sys\nprint(sys.stdin.read()[:10])\n");
    let node = fixture.write("check.mjs", "console.log(process.argv.length);\n");
    let data = fixture.write("report.json", "{}\n");
    let other = fixture.write("rows.csv", "a,b\n");
    let (python, node, data, other) = (
        python.display(),
        node.display(),
        data.display(),
        other.display(),
    );
    // The script alone runs contained wherever this host can contain it, so
    // each data form must too: a data grant that broke would fall back to
    // review and fail here on every platform with a sandbox.
    let contains = fixture
        .classify("omp", &format!("python3 {python}"))
        .reason_code
        == CONTAINED;
    assert!(contains || !cfg!(target_os = "macos"));
    for harness in ["omp", "claude-code", "codex", "qoder"] {
        for command in [
            format!("python3 {python} {data}"),
            format!("python3 {python} < {data}"),
            format!("python3 -I {python} < {data}; echo rc=$?"),
            format!("python3 {python} < {data} ; echo done"),
            format!("python3 {python} --input={data} {other} && echo clean"),
            format!("python3 {python} {data} 2>&1 | head -20"),
            format!("node {node} {data} {other}"),
        ] {
            let result = fixture.classify(harness, &command);
            assert_ne!(result.decision, "allow", "{harness}: {command}");
            if contains {
                assert_eq!(result.reason_code, CONTAINED, "{harness}: {command}");
                assert_eq!(result.minimum_action, "sandbox-required", "{command}");
            }
        }
    }
}

#[test]
fn a_data_file_of_any_size_is_still_read() {
    let fixture = Fixture::new();
    let python = fixture.write("check.py", "print(1)\n");
    let data = fixture.write("big.json", "{}\n");
    // Sparse, so the size costs no disk.
    std::fs::File::options()
        .write(true)
        .open(&data)
        .unwrap()
        .set_len(3 << 30)
        .unwrap();
    let command = format!("python3 {} {}", python.display(), data.display());
    let result = fixture.classify("omp", &command);
    if cfg!(target_os = "macos") {
        assert_eq!(result.reason_code, CONTAINED, "{command}");
    }
}

#[test]
fn data_operands_the_screen_refuses_keep_the_review() {
    let fixture = Fixture::new();
    let python = fixture.write("check.py", "print(1)\n");
    let data = fixture.write("report.json", "{}\n");
    let hidden = fixture.write(".cache/report.json", "{}\n");
    let secret = fixture.write("credentials.json", "{}\n");
    let link = fixture.scratch.join("linked.json");
    std::os::unix::fs::symlink(&data, &link).unwrap();
    let preload = fixture.write("preload.js", "console.log(1);\n");
    let node = fixture.write("main.mjs", "console.log(1);\n");
    let library = fixture.write("libcheck.so.1", "\0");
    let archive = fixture.write("tools.pyz", "\0");
    let alias = fixture.scratch.join("plain.json");
    std::fs::hard_link(&secret, &alias).unwrap();
    let (python, data, scratch) = (python.display(), data.display(), fixture.scratch.display());
    for command in [
        format!("python3 {python} {}", hidden.display()),
        format!("python3 {python} < {}", hidden.display()),
        format!("python3 {python} {}", secret.display()),
        format!("python3 {python} --key={}", secret.display()),
        format!("python3 {python} {}", link.display()),
        format!("python3 {python} {scratch}"),
        format!("python3 {python} {scratch}/missing.json"),
        // Words before the script belong to the interpreter.
        format!("node --require {} {}", preload.display(), node.display()),
        // Nor does naming that code again after the script make it data.
        format!(
            "node --require {0} {1} {0}",
            preload.display(),
            node.display()
        ),
        format!(
            "node --require={0} {1} {0}",
            preload.display(),
            node.display()
        ),
        format!(
            "node --title {0} --require {1} {0}",
            node.display(),
            preload.display()
        ),
        format!(
            "node --require {0} {1} < {0}",
            preload.display(),
            node.display()
        ),
        // Another source file is code the script could load or run.
        format!("python3 {python} {}", preload.display()),
        format!("python3 {python} < {}", preload.display()),
        format!("python3 {python} --plugin={}", node.display()),
        // A versioned library or a zipped Python app is code as well.
        format!("python3 {python} {}", library.display()),
        format!("python3 {python} {}", archive.display()),
        // A second name for a credential file is still that file.
        format!("python3 {python} {}", alias.display()),
        format!("python3 {python} < {}", alias.display()),
        // A command that only names the script reads its own input.
        format!("python3 {python}; cat \"{python}\" < {data}"),
        format!("python3 {python}; echo {python} < {data}"),
        // Redirect text inside a quoted argument opens nothing.
        format!("python3 {python} 'x < {data}'"),
        // A file the command writes is never read-granted.
        format!("python3 {python} {data} > {data}"),
        format!("python3 {python} < {data} > {data}"),
        format!("python3 {python} > {scratch}/out.json"),
        format!("python3 {python} {data} | tee {scratch}/out.json"),
        // Another program's input is not the script's data.
        format!("python3 {python}; wc -l < {data}"),
        format!("cat < {data} | python3 {python}"),
        format!("python3 {python} && sort < {data}"),
    ] {
        for harness in ["omp", "claude-code", "codex", "qoder"] {
            let result = fixture.classify(harness, &command);
            assert_ne!(result.reason_code, CONTAINED, "{harness}: {command}");
            assert_ne!(result.decision, "allow", "{harness}: {command}");
        }
    }
}
