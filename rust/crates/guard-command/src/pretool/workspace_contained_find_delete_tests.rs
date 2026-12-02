use super::regenerated_only;

fn words(command: &str) -> Vec<String> {
    command.split_whitespace().map(str::to_owned).collect()
}

#[test]
fn a_walk_bounded_to_bytecode_names_is_accepted() {
    for command in [
        ". -name *.pyc -delete",
        ". -type f -name *.pyc -delete",
        "src tests -name *.PYC -delete",
        ". -type d -name __pycache__ -delete",
        ". -name .git -prune -o -name *.pyc -delete",
        ". ( -name *.pyc -o -name *.pyo ) -delete",
        ". -maxdepth 3 -iname .DS_Store -delete",
    ] {
        assert!(regenerated_only(&words(command)), "{command}");
    }
}

#[test]
fn any_other_walk_is_refused() {
    for command in [
        // No name test, or one that reaches source.
        ". -delete",
        ". -type f -delete",
        ". -name *.py -delete",
        ". ( -name *.pyc -o -name *.py ) -delete",
        // A negated test only takes names away.
        ". ! -name *.pyc -delete",
        // `-delete` is not the last word, or is followed by another action.
        ". -name *.pyc -delete -print",
        ". -name *.pyc -print",
        // Symlinks followed, or a root the shell expands.
        "-L . -name *.pyc -delete",
        "$HOME -name *.pyc -delete",
        "~ -name *.pyc -delete",
        "* -name *.pyc -delete",
        "/ -name *.pyc -delete",
        ".. -name *.pyc -delete",
        "src/../.. -name *.pyc -delete",
        // A test the shape does not read.
        ". -newer x -name *.pyc -delete",
        "",
    ] {
        assert!(!regenerated_only(&words(command)), "{command}");
    }
}
