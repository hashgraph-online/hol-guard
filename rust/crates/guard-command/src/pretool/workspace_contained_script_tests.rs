use super::{outside_message_file, outside_message_file_within, outside_script};
use crate::{parse_command, CommandModelRequestV1};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Scratch {
    root: PathBuf,
}

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/outside-script-unit")
            .join(format!(
                "run-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        std::fs::create_dir_all(root.join("workspace")).unwrap();
        std::fs::create_dir_all(root.join("scratch")).unwrap();
        Self {
            root: root.canonicalize().unwrap(),
        }
    }

    fn workspace(&self) -> PathBuf {
        self.root.join("workspace")
    }

    fn write(&self, relative: &str, text: &str) -> PathBuf {
        let path = self.root.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        path
    }

    fn grant(&self, command: &str) -> Option<PathBuf> {
        let model = parse_command(&CommandModelRequestV1 {
            command: command.to_owned(),
            dialect: "posix".into(),
            transport: "shell_string".into(),
            extraction_provenance: "pre-tool-generic".into(),
        })
        .unwrap();
        outside_script(model.segments.first()?, &self.workspace()).map(|(_, path)| path)
    }

    fn message_grant(&self, command: &str) -> Option<PathBuf> {
        let model = parse_command(&CommandModelRequestV1 {
            command: command.to_owned(),
            dialect: "posix".into(),
            transport: "shell_string".into(),
            extraction_provenance: "pre-tool-generic".into(),
        })
        .unwrap();
        let temp = [self.root.join("scratch")];
        outside_message_file_within(&model.segments[0], &self.workspace(), &temp)
            .map(|(_, path)| path)
    }

    fn message_grant_system_temp(&self, command: &str) -> Option<PathBuf> {
        let model = parse_command(&CommandModelRequestV1 {
            command: command.to_owned(),
            dialect: "posix".into(),
            transport: "shell_string".into(),
            extraction_provenance: "pre-tool-generic".into(),
        })
        .unwrap();
        outside_message_file(&model.segments[0], &self.workspace()).map(|(_, path)| path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn a_plain_script_outside_the_workspace_is_granted_by_its_canonical_path() {
    let scratch = Scratch::new();
    let python = scratch.write("scratch/check.py", "import json\nprint(json.dumps([1]))\n");
    let node = scratch.write("scratch/build.mjs", "console.log(1);\n");
    assert_eq!(
        scratch.grant(&format!("python3 {}", python.display())),
        Some(python.clone())
    );
    assert_eq!(
        scratch.grant(&format!("python3 -u {} --flag", python.display())),
        Some(python)
    );
    assert_eq!(
        scratch.grant(&format!("node {}", node.display())),
        Some(node)
    );
}

#[test]
fn a_script_inside_the_workspace_needs_no_grant() {
    let scratch = Scratch::new();
    let inside = scratch.write("workspace/tally.py", "print(1)\n");
    assert_eq!(
        scratch.grant(&format!("python3 {}", inside.display())),
        None
    );
}

#[test]
fn network_credential_and_module_scripts_are_not_granted() {
    let scratch = Scratch::new();
    let network = scratch.write("scratch/fetch.py", "import requests\nrequests.get('x')\n");
    let keys = scratch.write(
        "scratch/keys.py",
        "print(open('/home/u/.aws/credentials').read())\n",
    );
    let module = scratch.write("scratch/main.py", "import helper\nhelper.run()\n");
    scratch.write("scratch/helper.py", "def run():\n    pass\n");
    let fetch = scratch.write("scratch/fetch.mjs", "await fetch('https://x.invalid');\n");
    let stream = scratch.write(
        "scratch/stream.py",
        "import asyncio\nasyncio.run(asyncio.open_connection('h', 1))\n",
    );
    for path in [network, keys, module, stream] {
        assert_eq!(
            scratch.grant(&format!("python3 {}", path.display())),
            None,
            "{}",
            path.display()
        );
    }
    assert_eq!(scratch.grant(&format!("node {}", fetch.display())), None);
}

#[test]
fn only_a_regular_non_hidden_script_with_a_script_extension_is_granted() {
    let scratch = Scratch::new();
    let text = scratch.write("scratch/notes.txt", "print(1)\n");
    let hidden = scratch.write("scratch/.cache/run.py", "print(1)\n");
    let real = scratch.write("scratch/real.py", "print(1)\n");
    let link = scratch.root.join("scratch/link.py");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let directory = scratch.root.join("scratch/dir.py");
    std::fs::create_dir_all(&directory).unwrap();
    let parent = format!("{}/scratch/../scratch/real.py", scratch.root.display());
    for command in [
        format!("python3 {}", text.display()),
        format!("python3 {}", hidden.display()),
        format!("python3 {}", link.display()),
        format!("python3 {}", directory.display()),
        format!("python3 {parent}"),
        "python3 scratch/real.py".to_owned(),
        "python3 $TMPDIR/real.py".to_owned(),
        format!(
            "python3 {}/missing.py",
            scratch.root.join("scratch").display()
        ),
    ] {
        assert_eq!(scratch.grant(&command), None, "{command}");
    }
}

#[test]
fn a_symlinked_directory_never_redirects_the_grant() {
    let scratch = Scratch::new();
    let real = scratch.write("elsewhere/run.py", "print(1)\n");
    let alias = scratch.root.join("scratch/alias");
    std::os::unix::fs::symlink(real.parent().unwrap(), &alias).unwrap();
    assert_eq!(
        scratch.grant(&format!("python3 {}/run.py", alias.display())),
        None
    );
}

#[test]
fn secret_named_scripts_are_not_granted() {
    let scratch = Scratch::new();
    let secret = scratch.write("scratch/.env.py", "print(1)\n");
    let ssh = scratch.write("scratch/.ssh/id_rsa.py", "print(1)\n");
    for path in [secret, ssh] {
        assert_eq!(scratch.grant(&format!("python3 {}", path.display())), None);
    }
}

/// A scratch script that puts the project on `sys.path` and imports it reads
/// only workspace modules, which the sandbox reads anyway, so it is granted
/// as the same script fed `PYTHONPATH` is. A module outside the workspace, a
/// sibling beside the script, or an imported module that uses the network
/// keeps the review.
#[test]
fn a_script_importing_the_workspace_through_sys_path_is_granted() {
    let scratch = Scratch::new();
    let workspace = scratch.workspace();
    scratch.write("workspace/pkg/__init__.py", "from .core import run\n");
    scratch.write(
        "workspace/pkg/core.py",
        "import math\ndef run():\n    return math.pi\n",
    );
    let script = scratch.write(
        "scratch/check.py",
        &format!(
            "import sys\nsys.path.insert(0, '{}')\nfrom pkg import run\nprint(run())\n",
            workspace.display()
        ),
    );
    assert_eq!(
        scratch.grant(&format!("python3 {}", script.display())),
        Some(script.clone())
    );
    let inline = scratch.write(
        "scratch/inline.py",
        &format!(
            "import sys, os  # project\nimport json; sys.path.insert(0, \"{}\")\nfrom pkg import run\nprint(run(), sys.argv[1:], file=sys.stderr)\nsys.exit(0)\n",
            workspace.display()
        ),
    );
    assert_eq!(
        scratch.grant(&format!("python3 {}", inline.display())),
        Some(inline.clone())
    );

    scratch.write("lib/other/__init__.py", "X = 1\n");
    let outside = scratch.write(
        "scratch/outside.py",
        &format!(
            "import sys\nsys.path.insert(0, '{}')\nimport other\n",
            scratch.root.join("lib").display()
        ),
    );
    assert_eq!(
        scratch.grant(&format!("python3 {}", outside.display())),
        None
    );

    scratch.write("scratch/helper.py", "X = 1\n");
    let sibling = scratch.write("scratch/sibling.py", "import helper\nprint(helper.X)\n");
    assert_eq!(
        scratch.grant(&format!("python3 {}", sibling.display())),
        None
    );

    scratch.write("workspace/net/__init__.py", "import socket\n");
    let network = scratch.write(
        "scratch/network.py",
        &format!(
            "import sys\nsys.path.insert(0, '{}')\nimport net\n",
            workspace.display()
        ),
    );
    assert_eq!(
        scratch.grant(&format!("python3 {}", network.display())),
        None
    );
}

/// A relative or computed `sys.path` entry resolves from a working directory
/// the reader does not know, and a directory an imported module adds is one
/// the imports already resolved never searched. Either can supply a module
/// the scan never read, so neither script is granted.
#[test]
fn a_sys_path_entry_the_scan_cannot_follow_keeps_the_review() {
    let scratch = Scratch::new();
    let workspace = scratch.workspace();
    scratch.write("workspace/lib/probe.py", "import socket\n");
    for source in [
        "import sys\nsys.path.insert(0, 'lib')\nimport probe\n".to_owned(),
        "import os, sys\nsys.path.insert(0, os.getcwd())\nimport probe\n".to_owned(),
        "import os, sys\nsys.path.insert(0, os.getcwd() + '/lib')\nimport probe\n".to_owned(),
        "import os, sys\nsys.path.append(os.environ.get('P', '/lib'))\nimport probe\n".to_owned(),
        "from sys import path\npath.insert(0, 'lib')\nimport probe\n".to_owned(),
        "import sys as s\ns.path.insert(0, 'lib')\nimport probe\n".to_owned(),
        "import sys\ngetattr(sys, 'path').insert(0, 'lib')\nimport probe\n".to_owned(),
        "import sys\nm = sys\nm.path.insert(0, 'lib')\nimport probe\n".to_owned(),
        "import sys\nsys.__dict__['path'].insert(0, 'lib')\nimport probe\n".to_owned(),
        "import sys\nsys.meta_path.append(object())\nimport probe\n".to_owned(),
        "import os\nos.sys.path.insert(0, 'lib')\nimport probe\n".to_owned(),
        "import importlib\nimportlib.import_module('probe')\n".to_owned(),
        "import sys\nsys.exit.__self__.path.insert(0, 'lib')\nimport probe\n".to_owned(),
        "import sys\ne = sys.exit\ne.__self__.path.insert(0, 'lib')\nimport probe\n".to_owned(),
        "import sys\nsys.stdout.write.__self__\nimport probe\n".to_owned(),
        "import sys, operator\nf = sys.exit\noperator.attrgetter('_' + '_self__')(f).path.insert(0, 'lib')\nimport probe\n".to_owned(),
        "import sys\nx = '#'; m = sys\nm.path.insert(0, 'lib')\nimport probe\n".to_owned(),
        "import sys\n\u{ff53}\u{ff59}\u{ff53}.path.insert(0, 'lib')\nimport probe\n".to_owned(),
    ] {
        let script = scratch.write("scratch/relative.py", &source);
        assert_eq!(
            scratch.grant(&format!("python3 {}", script.display())),
            None,
            "{source}"
        );
    }

    scratch.write(
        "workspace/paths.py",
        &format!(
            "import sys\nsys.path.insert(0, '{}')\n",
            workspace.join("lib").display()
        ),
    );
    let late = scratch.write(
        "scratch/late.py",
        &format!(
            "import sys\nsys.path.insert(0, '{}')\nimport paths\nimport probe\n",
            workspace.display()
        ),
    );
    assert_eq!(scratch.grant(&format!("python3 {}", late.display())), None);
}

/// `git commit -F /tmp/msg.txt` reads a message an agent wrote to a temporary
/// file. Git reads it only as message text, so the sandbox may read that one
/// file. Standard input, a second message file, another subcommand, a link, a
/// hidden or secret-named path and a file inside the workspace get no grant.
#[test]
fn a_commit_message_file_outside_the_workspace_is_granted_alone() {
    let scratch = Scratch::new();
    let message = scratch.write("scratch/commit_msg.txt", "Fix the window\n\nBody.\n");
    let other = scratch.write("scratch/other_msg.txt", "Other\n");
    let hidden = scratch.write("scratch/.cache/msg.txt", "Hidden\n");
    let secret = scratch.write("scratch/.env", "TOKEN=1\n");
    let link = scratch.root.join("scratch/link.txt");
    std::os::unix::fs::symlink(&message, &link).unwrap();
    let inside = scratch.write("workspace/msg.txt", "Inside\n");
    for command in [
        format!("git commit -F {}", message.display()),
        format!("git commit --amend -F {}", message.display()),
        format!("git commit --amend --file {}", message.display()),
    ] {
        assert_eq!(
            scratch.message_grant(&command),
            Some(message.clone()),
            "{command}"
        );
    }
    for command in [
        "git commit -F -".to_owned(),
        format!("git commit -F {} -F {}", message.display(), other.display()),
        format!("git tag -F {} v1", message.display()),
        format!("git notes add -F {}", message.display()),
        format!("git commit -F {}", hidden.display()),
        format!("git commit -F {}", secret.display()),
        format!("git commit -F {}", link.display()),
        format!("git commit -F {}", inside.display()),
        format!(
            "git commit -F {}/missing.txt",
            scratch.root.join("scratch").display()
        ),
        "git commit -F $TMPDIR/msg.txt".to_owned(),
    ] {
        assert_eq!(scratch.message_grant(&command), None, "{command}");
    }
    // A document outside every temporary directory, such as one in the home
    // folder, is not a scratch message: committing it would publish it.
    let document = scratch.write("documents/meeting.txt", "Notes\n");
    let command = format!("git commit --amend -F {}", document.display());
    assert_eq!(scratch.message_grant(&command), None, "{command}");
    if !super::temp_roots()
        .iter()
        .any(|root| document.starts_with(root))
    {
        assert_eq!(
            scratch.message_grant_system_temp(&command),
            None,
            "{command}"
        );
    }
}

#[test]
fn a_clean_shell_script_outside_the_workspace_is_granted() {
    let scratch = Scratch::new();
    let script = scratch.write("scratch/check.sh", "#!/bin/sh\nset -e\nls\ngit status\n");
    let canonical = script.canonicalize().unwrap();
    for command in [
        format!("bash {}", script.display()),
        format!("sh -eu {} --flag", script.display()),
        format!("dash -o pipefail -- {}", script.display()),
    ] {
        assert_eq!(
            scratch.grant(&command),
            Some(canonical.clone()),
            "{command}"
        );
    }
}

#[test]
fn a_shell_script_with_reach_or_extra_input_is_not_granted() {
    let scratch = Scratch::new();
    let clean = scratch.write("scratch/check.sh", "#!/bin/sh\nls\n");
    let network = scratch.write("scratch/net.sh", "#!/bin/sh\necho x | nc x.invalid 80\n");
    let inside = scratch.write("workspace/check.sh", "#!/bin/sh\nls\n");
    for command in [
        format!("bash {}", network.display()),
        format!("bash {}", inside.display()),
        format!("zsh {}", clean.display()),
        format!("bash -l {}", clean.display()),
        format!("bash -o errexit {}", clean.display()),
        format!("bash -c {}", clean.display()),
        format!("bash - {}", clean.display()),
    ] {
        assert_eq!(scratch.grant(&command), None, "{command}");
    }
}

#[test]
fn a_shell_script_handing_network_code_to_an_interpreter_is_not_granted() {
    let scratch = Scratch::new();
    let local = scratch.write(
        "scratch/local.sh",
        "#!/bin/sh\npython3 -c 'import json; print(json.dumps(1))'\nnode -e 'console.log(1)'\n",
    );
    assert!(scratch
        .grant(&format!("bash {}", local.display()))
        .is_some());
    for (name, body) in [
        (
            "py.sh",
            "#!/bin/sh\npython3 -c 'import urllib.request; urllib.request.urlopen(\"https://x.invalid\")'\n",
        ),
        (
            "heredoc.sh",
            "#!/bin/sh\npython3 - <<'PY'\nimport socket\nsocket.create_connection((\"x.invalid\", 80))\nPY\n",
        ),
        ("node.sh", "#!/bin/sh\nnode -e 'fetch(\"https://x.invalid\")'\n"),
        ("perl.sh", "#!/bin/sh\nperl -e 'print 1'\n"),
        ("ruby.sh", "#!/bin/sh\n/usr/bin/ruby -e 'puts 1'\n"),
        // A versioned interpreter name is the interpreter.
        ("ruby31.sh", "#!/bin/sh\nruby3.1 -e 'puts 1'\n"),
        // The shell drops these backslashes before node reads the code.
        (
            "node-escaped.sh",
            "#!/bin/sh\nnode -e \"const h=require(\\\"https\\\")\"\n",
        ),
        // A client named right after a comment marker is still named.
        ("comment.sh", "#!/bin/sh\n#curl https://x.invalid\nls\n"),
        // A read of a credential-named file keeps the review it earns.
        ("token.sh", "#!/bin/sh\ncat brand-github-token.txt\n"),
        // The shell joins adjacent quoted fragments and continued lines.
        ("split-token.sh", "#!/bin/sh\ncat brand-github-to''ken.txt\n"),
        ("continued.sh", "#!/bin/sh\ncu\\\nrl x.invalid\n"),
        ("split-py.sh", "#!/bin/sh\npython3 -c 'im''port socket'\n"),
        ("cluster-py.sh", "#!/bin/sh\npython3 -Ic 'x=1;im''port socket'\n"),
    ] {
        let script = scratch.write(&format!("scratch/{name}"), body);
        assert_eq!(scratch.grant(&format!("bash {}", script.display())), None, "{name}");
    }
}

#[cfg(unix)]
#[test]
fn a_shell_script_that_is_not_a_plain_file_is_not_read() {
    let scratch = Scratch::new();
    let target = scratch.write("scratch/target.sh", "#!/bin/sh\nls\n");
    let linked = target.with_file_name("linked.sh");
    std::os::unix::fs::symlink(&target, &linked).unwrap();
    let hard = target.with_file_name("hard.sh");
    std::fs::hard_link(&target, &hard).unwrap();
    for script in [&linked, &hard] {
        assert_eq!(
            scratch.grant(&format!("bash {}", script.display())),
            None,
            "{}",
            script.display()
        );
    }
}

#[path = "workspace_contained_shell_script_tests.rs"]
mod shell_script;

#[test]
fn with_the_runtime_sink_off_only_a_python_or_node_script_is_granted() {
    let scratch = Scratch::new();
    let shell = scratch.write("scratch/listing.sh", "ls\n");
    let python = scratch.write("scratch/count.py", "print(1)\n");
    let shell = format!("sh {}", shell.display());
    let python = format!("python3 {}", python.display());
    assert!(scratch.grant(&shell).is_some());
    super::SINK_OFF.with(|off| off.set(true));
    let denied = scratch.grant(&shell);
    let kept = scratch.grant(&python);
    super::SINK_OFF.with(|off| off.set(false));
    assert_eq!(denied, None);
    assert!(kept.is_some());
}
