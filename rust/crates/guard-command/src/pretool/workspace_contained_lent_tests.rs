use super::{covers, lent};
use crate::pretool::workspace_contained::entry::tests::guard_home;
use crate::pretool::workspace_contained_tests::{controls, host, CONTAINED};
use std::path::{Path, PathBuf};

#[path = "workspace_contained_lent_folder_tests.rs"]
mod folders;

/// A home folder outside the temporary directories, holding the project in
/// hand and another one.
struct Place {
    home: PathBuf,
}

impl Place {
    fn new(name: &str) -> Self {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
        std::fs::create_dir_all(&target).unwrap();
        Self::under(&target, name)
    }

    fn under(root: &Path, name: &str) -> Self {
        let home = root
            .canonicalize()
            .unwrap()
            .join(format!("lent-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let place = Self { home };
        for file in [
            "work/project/.git/HEAD",
            "work/other/.git/HEAD",
            "work/other/.env",
            "work/other/id_rsa",
            "work/other/data/rows.csv",
            "work/project/tool.py",
            "loose.csv",
            ".ssh/id_rsa",
        ] {
            place.file(file, "print(1)\n");
        }
        place
    }

    fn path(&self, name: &str) -> PathBuf {
        self.home.join(name)
    }

    fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.path(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        path
    }

    fn lent(&self, command: &str) -> Vec<PathBuf> {
        let command = command.replace("HOME", self.home.to_str().unwrap());
        lent(&command, &self.path("work/project"), Some(&self.home), None)
    }

    fn decide(&self, command: &str, guard_home: &Path) -> (String, String) {
        let command = command.replace("HOME", self.home.to_str().unwrap());
        let workspace = self.path("work/project");
        let context = crate::pretool::PathContext {
            guard_home: guard_home.to_str(),
            ..crate::pretool::PathContext::for_session(self.home.to_str(), workspace.to_str(), None)
        };
        let result = crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
            "omp",
            "PreToolUse",
            &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
            Some(&controls()),
            None,
            context,
            None,
        );
        (result.minimum_action, result.reason_code)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

#[test]
fn a_command_is_lent_the_other_project_path_it_names() {
    let place = Place::new("named");
    let rows = place.path("work/other/data/rows.csv");
    let data = place.path("work/other/data");
    for (command, expected) in [
        ("python3 tool.py HOME/work/other/data/rows.csv", &rows),
        ("python3 tool.py --in=HOME/work/other/data/rows.csv", &rows),
        (
            "python3 -c \"open('HOME/work/other/data/rows.csv')\"",
            &rows,
        ),
        ("python3 tool.py HOME/work/other/data/*.csv", &data),
        (
            "python3 tool.py HOME/work/other/data/ HOME/work/other/data/rows.csv",
            &data,
        ),
    ] {
        assert_eq!(place.lent(command), vec![expected.clone()], "{command}");
    }
}

#[test]
fn nothing_private_broad_or_linked_is_lent() {
    let place = Place::new("private");
    let secret = format!("{}{}", "jAKrQsxs1", "8a5qvzhwtM0");
    place.file("work/other/pasted.log", &format!("apiKey: '{secret}'\n"));
    place.file("Library/app/.git/HEAD", "x");
    place.file("Library/app/notes.txt", "x");
    #[cfg(unix)]
    {
        let link = |from: &str, to: &str| {
            std::os::unix::fs::symlink(place.path(from), place.path(to)).unwrap();
        };
        link("work/other/data", "work/other/linked");
        link("loose.csv", "work/other/linked.csv");
        std::fs::hard_link(place.path("loose.csv"), place.path("work/other/second.csv")).unwrap();
    }
    for path in [
        "HOME",
        "HOME/work",
        "HOME/loose.csv",
        "HOME/.ssh",
        "HOME/.ssh/id_rsa",
        "HOME/Library/app/notes.txt",
        "HOME/work/project",
        "HOME/work/project/tool.py",
        "HOME/work/other/.env",
        "HOME/work/other/.git",
        "HOME/work/other/id_rsa",
        "HOME/work/other/pasted.log",
        "HOME/work/other/linked",
        "HOME/work/other/linked/rows.csv",
        "HOME/work/other/linked.csv",
        "HOME/work/other/second.csv",
        "HOME/work/other/missing.csv",
        "HOME/work/other/../other/data",
        "/",
        "/etc",
        "/etc/passwd",
        "/tmp",
    ] {
        let command = format!("python3 tool.py {path}");
        assert_eq!(place.lent(&command), Vec::<PathBuf>::new(), "{path}");
    }
}

/// The sandbox hides what is named like a credential. A folder that holds one
/// keeps the review too, and so does one that could not be looked through.
#[cfg(unix)]
#[test]
fn a_folder_that_holds_something_private_is_not_lent() {
    let place = Place::new("holds");
    let data = place.path("work/other/data");
    let command = "python3 tool.py HOME/work/other/data";
    place.file("work/other/data/deep/more.csv", "1\n");
    assert_eq!(place.lent(command), vec![data.clone()]);
    assert!(place.lent("python3 tool.py HOME/work/other").is_empty());
    // A file that only tells tools how to treat the others is no reason.
    place.file("work/other/data/.gitignore", "*.tmp\n");
    assert_eq!(place.lent(command), vec![data.clone()]);
    for name in [
        ".env",
        ".git",
        ".settings",
        "id_rsa",
        "server.pem",
        "store.P12",
    ] {
        let private = place.file(&format!("work/other/data/deep/{name}"), "x\n");
        assert!(place.lent(command).is_empty(), "{name}");
        std::fs::remove_file(private).unwrap();
        assert_eq!(place.lent(command), vec![data.clone()], "{name}");
    }
    let second = data.join("deep/second.csv");
    std::fs::hard_link(place.path("loose.csv"), &second).unwrap();
    assert!(place.lent(command).is_empty(), "a file with two names");
    std::fs::remove_file(second).unwrap();
    for index in 0..super::MAX_ENTRIES {
        std::fs::File::create(data.join(format!("{index}.csv"))).unwrap();
    }
    assert!(place.lent(command).is_empty(), "too many files to look at");
}

/// Another account may have written a temporary file that is open to it.
#[cfg(unix)]
#[test]
fn a_temporary_file_others_may_write_is_not_lent() {
    use std::os::unix::fs::PermissionsExt;
    let place = Place::new("open");
    let folder = Path::new("/tmp")
        .canonicalize()
        .unwrap()
        .join(format!("lent-open-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let mode = |path: &Path, mode| {
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    };
    mode(&folder, 0o700);
    let rows = folder.join("rows.csv");
    std::fs::write(&rows, "1\n").unwrap();
    let command = format!("python3 tool.py {}", rows.display());
    let mut found = Vec::new();
    for bits in [0o600, 0o644, 0o664, 0o646] {
        mode(&rows, bits);
        found.push(!place.lent(&command).is_empty());
    }
    std::fs::remove_dir_all(&folder).unwrap();
    assert_eq!(found, [true, true, false, false]);
}

/// A name in quotes may hold a blank, and what stands before it is another
/// path, which the command does not name.
#[test]
fn a_part_of_a_longer_name_is_not_lent() {
    let place = Place::new("parts");
    place.file("work/other/data two/rows.csv", "1\n");
    for command in [
        "python3 tool.py 'HOME/work/other/data two/rows.csv'",
        "python3 tool.py \"HOME/work/other/data two/rows.csv\"",
        "python3 tool.py HOME/work/other/data\\ two/rows.csv",
        "python3 tool.py \"$ROOT\"HOME/work/other/data/rows.csv",
        "python3 tool.py base\"HOME/work/other/data/rows.csv\"",
        "python3 tool.py $(pwd)HOME/work/other/data/rows.csv",
    ] {
        assert!(place.lent(command).is_empty(), "{command}");
    }
    let rows = place.path("work/other/data/rows.csv");
    for command in [
        "python3 tool.py 'HOME/work/other/data/rows.csv'",
        "python3 tool.py \"a b\" \"HOME/work/other/data/rows.csv\"",
        "echo it's; python3 tool.py HOME/work/other/data/rows.csv",
    ] {
        let expected = if command.starts_with("echo") {
            Vec::new()
        } else {
            vec![rows.clone()]
        };
        assert_eq!(place.lent(command), expected, "{command}");
    }
}

/// The shell joins what stands behind a path without a blank to its name, so
/// the folder that the name only begins is not lent.
#[test]
fn a_path_whose_name_goes_on_is_not_lent() {
    let place = Place::new("goes-on");
    for command in [
        "python3 tool.py \"HOME/work/other/data\"junk",
        "python3 tool.py 'HOME/work/other/data'junk",
        "python3 tool.py \"HOME/work/other/data\"'junk'",
        "python3 tool.py \"HOME/work/other/data\"$NAME",
        "python3 tool.py \"HOME/work/other/data\"{1,2}",
        "python3 tool.py \"HOME/work/other/data\"/../notes",
        "python3 tool.py HOME/work/other/data\"junk\"",
        "python3 tool.py HOME/work/other/data''junk",
        "python3 tool.py HOME/work/other/data{1,2}",
        "python3 tool.py {HOME/work/other/data,HOME/work/other/data}junk",
        "python3 tool.py HOME/work/other/data[0-9]",
        "python3 tool.py HOME/work/other/data=junk",
        "python3 tool.py HOME/work/other/data,junk",
        "python3 tool.py HOME/work/other/data:junk",
        "python3 tool.py \"HOME/work/other/data;junk\"",
        "python3 tool.py \"HOME/work/other/data&junk\"",
        "python3 tool.py \"HOME/work/other/data(1)\"",
        "python3 tool.py \"HOME/work/other/data'junk\"",
        "bash -c \"python3 tool.py 'HOME/work/other/data'junk\"",
    ] {
        assert!(place.lent(command).is_empty(), "{command}");
    }
    let data = vec![place.path("work/other/data")];
    for command in [
        "python3 tool.py \"HOME/work/other/data\";ls",
        "python3 tool.py \"HOME/work/other/data\"|head",
        "(python3 tool.py HOME/work/other/data)",
        "python3 tool.py HOME/work/other/data>out.txt",
        "python3 tool.py --in=HOME/work/other/data:HOME/work/other/data",
        "python3 tool.py HOME/work/other/data/{rows,more}.csv",
        "bash -c \"python3 tool.py 'HOME/work/other/data'\"",
        "python3 -c \"import os; os.listdir('HOME/work/other/data')\"",
        "python3 - <<'EOF'\nfor d in ['HOME/work/other/data', '.']:\n    print(d)\nEOF",
        "python3 - <<'EOF'\nopen(\"HOME/work/other/data\",\"r\")\nEOF",
        "python3 - <<'EOF'\nnames = {\"HOME/work/other/data\": 1}\nEOF",
    ] {
        assert_eq!(place.lent(command), data, "{command}");
    }
}

/// The shell never opens what a comment names, so the reader of the command
/// is not told of a path by it either.
#[test]
fn a_path_only_a_comment_names_is_not_lent() {
    let place = Place::new("comments");
    place.file("work/other/data/rows.csv", "1\n");
    for command in [
        "python3 tool.py # HOME/work/other/data/rows.csv",
        "python3 tool.py;# HOME/work/other/data",
        "# HOME/work/other/data/rows.csv\npython3 tool.py",
        "python3 tool.py 'a' # see HOME/work/other/data/rows.csv",
        "python3 - <<'EOF'\nprint(1)  # HOME/work/other/data/rows.csv\nEOF",
        "python3 -c 'print(1)\nprint(2)' # ' HOME/work/other/data/rows.csv",
        "python3 tool.py a\\\\ # HOME/work/other/data/rows.csv",
    ] {
        assert!(place.lent(command).is_empty(), "{command}");
    }
    let rows = vec![place.path("work/other/data/rows.csv")];
    for command in [
        "python3 tool.py HOME/work/other/data/rows.csv # the rows",
        "python3 tool.py '#' HOME/work/other/data/rows.csv",
        "python3 tool.py \"a # b\" HOME/work/other/data/rows.csv",
        "python3 tool.py issue#4 HOME/work/other/data/rows.csv",
        "python3 tool.py $# ${#A} HOME/work/other/data/rows.csv",
        "python3 tool.py \\# HOME/work/other/data/rows.csv",
        "python3 tool.py a\\ # HOME/work/other/data/rows.csv",
        "# the rows\npython3 tool.py HOME/work/other/data/rows.csv",
    ] {
        assert_eq!(place.lent(command), rows, "{command}");
    }
}

#[test]
fn a_command_that_names_too_many_paths_is_lent_none() {
    let place = Place::new("many");
    let mut command = "python3 tool.py".to_owned();
    for index in 0..9 {
        place.file(&format!("work/other/part{index}.csv"), "1\n");
        command.push_str(&format!(" HOME/work/other/part{index}.csv"));
    }
    assert!(place.lent(&command).is_empty());
}

#[test]
fn a_lent_folder_covers_no_hidden_or_credential_path() {
    let place = Place::new("covers");
    let other = place.path("work/other");
    let roots = [other.clone()];
    for name in ["data", "data/rows.csv", "missing.csv"] {
        assert!(covers(&roots, other.join(name).to_str().unwrap()), "{name}");
    }
    for name in [
        ".env",
        "id_rsa",
        ".git/config",
        "../project/tool.py",
        "a/../../project",
    ] {
        assert!(
            !covers(&roots, other.join(name).to_str().unwrap()),
            "{name}"
        );
    }
    assert!(!covers(&roots, "work/other/data"));
    assert!(!covers(&roots, &format!("{}-two/a", other.display())));
}

/// Reads of a named path in another project run in the sandbox once entry is
/// on, and wait for a person while it is off.
#[test]
fn a_read_of_a_named_path_in_another_project_runs_contained() {
    let place = Place::new("quiet");
    let on = guard_home("lent-on", &["omp"]);
    let off = guard_home("lent-off", &[]);
    for command in [
        "python3 tool.py HOME/work/other/data/rows.csv",
        "python3 tool.py HOME/work/other/data/rows.csv | head -5",
        "python3 tool.py --rows=HOME/work/other/data/rows.csv",
        "python3 - <<'EOF'\nprint(open('HOME/work/other/data/rows.csv').read())\nEOF",
        "python3 - <<'EOF'\nimport glob\nprint(glob.glob('HOME/work/other/data/*.csv'))\nEOF",
    ] {
        assert_eq!(place.decide(command, &off).0, "review", "{command}");
        let after = place.decide(command, &on);
        // An argument that names Guard keeps its review, and the path does when
        // the checkout is called `hol-guard`. The gate runs this from elsewhere.
        let names_guard = command.starts_with("python3 tool.py")
            && place.home.to_string_lossy().contains("hol-guard");
        if cfg!(unix) && host() && !names_guard {
            assert_eq!(after.1, CONTAINED, "{command}");
        } else {
            assert_eq!(after.0, "review", "{command}");
        }
    }
}

/// The loan is for reading named, ordinary files. Everything else keeps the
/// stop it has with entry off.
#[test]
fn a_write_or_a_private_read_beside_a_loan_keeps_its_stop() {
    let place = Place::new("stopped");
    let on = guard_home("lent-stop-on", &["omp"]);
    let off = guard_home("lent-stop-off", &[]);
    for command in [
        "python3 - <<'EOF'\nopen('HOME/work/other/data/rows.csv', 'w').write('x')\nEOF",
        "python3 - <<'EOF'\nimport os\nos.remove('HOME/work/other/data/rows.csv')\nEOF",
        "python3 - <<'EOF'\nimport shutil\nshutil.rmtree('HOME/work/other/data')\nEOF",
        "python3 - <<'EOF'\nimport os\nprint(os.listdir('HOME'))\nEOF",
        "python3 - <<'EOF'\nprint(open('HOME/work/other/id_rsa').read())\nEOF",
        "python3 - <<'EOF'\nprint(open('HOME/work/other/.env').read())\nEOF",
        "python3 - <<'EOF'\nprint(open('HOME/work/other/data' + '/../id_rsa').read())\nEOF",
        "python3 - <<'EOF'\nprint(open('HOME/work/other/data' '/../id_rsa').read())\nEOF",
        "python3 - <<'EOF'\nprint(open('HOME/work' + ('/other/data/rows.csv')).read())\nEOF",
        "python3 - <<'EOF'\nprint(open(('HOME/work/other/data') + '/../id_rsa').read())\nEOF",
        "python3 - <<'EOF'\nprint(open('HOME/work/other/data'.replace('data', 'id_rsa')).read())\nEOF",
        "python3 - <<'EOF'\nprint(open('HOME/work/other/%s' % 'id_rsa').read())\nEOF",
        "python3 - <<'EOF'\nimport os\nprint(os.listdir('HOME/work/other'))\nEOF",
        "python3 - <<'EOF'\nprint(open('HOME/loose.csv').read())\nEOF",
        "python3 tool.py HOME/loose.csv",
        "python3 tool.py -o HOME/work/other/data/rows.csv",
        "python3 tool.py --output=HOME/work/other/data/rows.csv",
        "python3 HOME/work/other/tool.py",
        "python3 tool.py > HOME/work/other/data/rows.csv",
        "mv HOME/work/other/data/rows.csv rows.csv",
        "sed -i s/a/b/ HOME/work/other/data/rows.csv",
        "rm HOME/work/other/data/rows.csv",
        // `jq` reads the environment, and following a file never ends.
        "jq -n env HOME/work/other/data/rows.csv",
        "jq -n '[inputs]' HOME/work/other/data/rows.csv",
        "tail -F HOME/work/other/data/rows.csv",
        "tail -f --retry HOME/work/other/data/rows.csv",
        "tail -qF HOME/work/other/data/rows.csv",
    ] {
        let before = place.decide(command, &off);
        assert_ne!(before.0, "allow", "{command}");
        assert_eq!(place.decide(command, &on), before, "{command}");
    }
    // Guard settles a plain copy itself, whatever the sandbox does.
    let copy = "cp tool.py HOME/work/other/data/rows.csv";
    assert_eq!(place.decide(copy, &on), place.decide(copy, &off), "{copy}");
}

/// Code in a heredoc is judged as the same code after `-c` is, and what
/// stands beside it as if the code were not there.
#[test]
fn harmless_code_in_a_heredoc_runs_contained_wherever_it_starts() {
    let place = Place::new("fed");
    place.file("work/project/docs/table.csv", "a,b\n");
    place.file("work/project/python3", "#!/bin/sh\n");
    let on = guard_home("lent-fed-on", &["omp"]);
    let off = guard_home("lent-fed-off", &[]);
    for command in [
        "cd docs && python3 - <<'EOF'\nx = open('table.csv').read()\nprint(len(x))\nEOF",
        "cd docs; python3 - <<'EOF' | head -3\nx = open('table.csv').read()\nprint(len(x))\nEOF",
        "python3 -I -u - <<'EOF' | head -3 # keep it short\nprint(1)\nEOF",
        "python3 - <<'EOF'\nimport json\nprint(json.dumps({}))\nEOF\nls docs; echo done",
    ] {
        let after = place.decide(command, &on);
        if cfg!(unix) && host() {
            assert_eq!(after.1, CONTAINED, "{command}");
        } else {
            assert_ne!(after.0, "allow", "{command}");
        }
    }
    for command in [
        "cd docs && python3 - <<'EOF'\nimport os\nos.remove('table.csv')\nEOF",
        "cd docs && python3 - <<'EOF'\nopen('table.csv', 'w').write('x')\nEOF",
        "cd docs && python3 - <<'EOF'\np = 'HOME/loose.csv'\nprint(open(p).read())\nEOF",
        "cd docs && python3 - <<'EOF'\nprint(open('../../other/.env').read())\nEOF",
        "cd docs && python3 - <<'EOF'\nimport urllib.request as u\nu.urlopen('https://example.com')\nEOF",
        "cd docs && python3 - <<'EOF'\nimport subprocess\nsubprocess.run(['rm', 'table.csv'])\nEOF",
        "cd docs && node - <<'EOF'\nrequire('fs').rmSync('table.csv')\nEOF",
        "node - <<'EOF'\nmodule['requ' + 'ire']('fs').unlinkSync('tool.py')\nEOF",
        "node - <<'EOF'\nconsole.log(1 + 1)\nEOF",
        "node - <<'EOF'\nfs.rmSync('tool.py')\nEOF",
        "node - <<'EOF'\n[]['fil' + 'ter']['const' + 'ructor']('return 1')()\nEOF",
        "./python3 - <<'EOF'\nprint(1)\nEOF",
        "HOME/work/project/python3 - <<'EOF'\nprint(1)\nEOF",
        "/opt/sample/bin/python -I - <<'EOF'\nprint(1)\nEOF",
        "cd docs && ../python3 - <<'EOF'\nprint(1)\nEOF",
        "cd docs && python3 - <<'EOF'; rm table.csv\nx = 1\nEOF",
        "cd docs && python3 - <<'EOF' > ../tool.py\nx = 1\nEOF",
        "cd docs && python3 - <<'EOF' | bash\nprint('ls')\nEOF",
        "cd docs && bash <<'EOF'\nrm table.csv\nEOF",
        // Python reads these otherwise than they look.
        "python3 - <<'EOF'\nｅｘｅｃ('print(1)')\nEOF",
        "python3 - <<'EOF'\n# -*- coding: utf-7 -*-\nimport json\nprint(json.dumps({}))\nEOF",
        "python3 - <<'EOF'\nprint(f\"{ｅｘｅｃ('import os')}\")\nEOF",
        // What stands before could write a module, and what follows runs one.
        "sed -n '1p;w helper.py' docs/table.csv; python3 - <<'EOF'\nimport textwrap\nprint(1)\nEOF",
        "python3 - <<'EOF'\nprint(1)\nEOF\nbash run.sh",
    ] {
        let before = place.decide(command, &off);
        assert_ne!(before.0, "allow", "{command}");
        assert_eq!(place.decide(command, &on), before, "{command}");
    }
}
