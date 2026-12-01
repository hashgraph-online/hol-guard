use super::*;

fn segment(command: &str) -> CommandSegmentV1 {
    let request = crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    };
    crate::parse_command(&request).unwrap().segments.remove(0)
}

#[test]
fn relative_names_drop_the_current_directory_and_refuse_a_parent_step() {
    assert_eq!(
        relative_names("docs/guide.md"),
        Some(vec!["docs".to_owned(), "guide.md".to_owned()])
    );
    assert_eq!(relative_names("./docs/"), Some(vec!["docs".to_owned()]));
    assert_eq!(relative_names("."), Some(Vec::new()));
    assert_eq!(relative_names("docs/../.env"), None);
    assert_eq!(relative_names("../app/.env"), None);
}

#[test]
fn a_dereferencing_search_or_an_in_place_edit_reaches_further() {
    for command in [
        "grep -R retry docs",
        "grep -rnR retry docs",
        "grep --dereference-recursive retry docs",
        "sed -i 1d README.md",
        "sed -i.bak 1d README.md",
        "sed --in-place 1d README.md",
        "sed -ni 1p README.md",
    ] {
        let segment = segment(command);
        assert!(
            segment
                .arguments
                .iter()
                .any(|argument| reaches_further(&segment, argument)),
            "{command}"
        );
    }
    for command in [
        "grep -rn retry docs",
        "sed -n 1,60p README.md",
        "head -5 README.md",
    ] {
        let segment = segment(command);
        assert!(
            !segment
                .arguments
                .iter()
                .any(|argument| reaches_further(&segment, argument)),
            "{command}"
        );
    }
}

#[test]
fn only_plain_readers_are_admitted() {
    for command in [
        "cat a",
        "head -5 a",
        "tail a",
        "sed -n 1p a",
        "grep -n x a",
        "wc -l a",
        "ls a",
    ] {
        assert!(checkout_reader(&segment(command)), "{command}");
    }
    for command in ["rg x a", "awk 1 a", "cp a b", "python3 a"] {
        assert!(!checkout_reader(&segment(command)), "{command}");
    }
}
