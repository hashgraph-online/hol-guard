use super::peel;
use std::path::{Path, PathBuf};

fn workspace(name: &str) -> PathBuf {
    let root =
        std::env::temp_dir().join(format!("guard-sinkpeel-nl-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root.canonicalize().unwrap()
}

fn read(command: &str, root: &Path) -> Result<Option<(String, Option<bool>)>, &'static str> {
    peel(command, root.to_str().unwrap(), None, None, false)
        .map(|core| core.map(|core| (core.core, core.output.map(|output| output.merge_stderr))))
}

/// Agents often end a command with a newline. The shell runs it as if the
/// newline were not there, and so must the peel: lexed, the newline hid a
/// trailing `2>&1` or a heredoc's terminator, and the contained run fell to
/// Guard's own sink, which refused it with exit 126.
#[test]
fn a_trailing_newline_reads_as_the_command_without_it() {
    let root = workspace("same");
    for command in [
        "python -c \"import json\" 2>&1",
        "python3 -c \"import json\" | head -3",
        "python3 << 'EOF'\nprint('ok')\nEOF",
        "python -c \"\nimport json\nprint(json.__name__)\n\" 2>&1",
    ] {
        let plain = read(command, &root);
        assert!(plain.is_ok(), "{command:?}");
        for ending in ["\n", "\n\n", " \n", "\t\n "] {
            assert_eq!(
                read(&format!("{command}{ending}"), &root),
                plain,
                "{command:?}{ending:?}"
            );
        }
    }
    let merged = read("python -c \"import json\" 2>&1\n", &root).unwrap();
    assert_eq!(merged.map(|(_, merge)| merge), Some(Some(true)));
}
