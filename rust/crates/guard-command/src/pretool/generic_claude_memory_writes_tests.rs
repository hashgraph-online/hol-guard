use super::note_name;

#[test]
fn only_plain_markdown_names_are_memory_notes() {
    for leaf in [
        "MEMORY.md",
        "release-steps.md",
        "ci_runs.md",
        "v2.notes.md",
        "a.md",
    ] {
        assert!(note_name(leaf), "{leaf}");
    }
    let long = format!("{}.md", "n".repeat(126));
    for leaf in [
        ".md",
        ".hidden.md",
        "notes",
        "notes.txt",
        "notes.md.sh",
        "notes.MD",
        "release steps.md",
        "notes;rm.md",
        "nötes.md",
        long.as_str(),
    ] {
        assert!(!note_name(leaf), "{leaf}");
    }
}
