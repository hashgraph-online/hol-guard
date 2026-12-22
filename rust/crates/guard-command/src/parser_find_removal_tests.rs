use super::find_regenerated_removal;

fn words(command: &str) -> Vec<String> {
    command.split_whitespace().map(str::to_owned).collect()
}

fn accepted(command: &str) -> bool {
    find_regenerated_removal(&words(command)).is_some()
}

#[test]
fn a_walk_bounded_to_regenerated_names_is_accepted() {
    for command in [
        ". -name *.pyc -delete",
        ". -type f -name *.pyc -delete",
        "src tests -name *.PYC -delete",
        ". -type d -name __pycache__ -delete",
        ". -name .git -prune -o -name *.pyc -delete",
        ". ( -name *.pyc -o -name *.pyo ) -delete",
        ". -maxdepth 3 -iname .DS_Store -delete",
        ". -name *.pyc -exec rm -f {} +",
        ". -name *.pyc -exec rm {} ;",
        ". -type d -name __pycache__ -exec rm -rf {} +",
        ". -name __pycache__ -type d -exec rm -r -f {} +",
        ". -type d -name .pytest_cache -exec rm --recursive --force {} ;",
        ". ( -name __pycache__ -o -name .mypy_cache ) -exec rm -Rfv {} +",
    ] {
        assert!(accepted(command), "{command}");
    }
}

#[test]
fn a_walk_rooted_at_cache_directories_is_a_recursive_removal() {
    for command in [
        ".pytest_cache -type f -delete",
        "./.pytest_cache/ -delete",
        "src/__pycache__ -name *.py -delete",
        ".mypy_cache .ruff_cache -type f -delete",
        "__pycache__ -exec rm -rf {} +",
    ] {
        let words = words(command);
        let removal = find_regenerated_removal(&words).expect(command);
        assert!(removal.recursive && removal.cache_roots, "{command}");
    }
    for command in [
        // A root that is not a cache, beside one that is.
        ".pytest_cache src -type f -delete",
        // A name that only starts like a cache, or a cache above the root.
        ".pytest_cache_old -type f -delete",
        ".pytest_cache/.. -delete",
        "/tmp/.pytest_cache -delete",
        "-L .pytest_cache -delete",
        "$CACHE/.pytest_cache -delete",
        ".pytest_cache -type f -print",
        ".pytest_cache -exec shred -u {} +",
    ] {
        assert!(!accepted(command), "{command}");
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
        ". -exec rm -rf {} +",
        ". -name *.py -exec rm -f {} +",
        // A recursive removal of a name that is not a cache directory.
        ". -name *.pyc -exec rm -rf {} +",
        ". -name .DS_Store -exec rm -r {} +",
        ". ( -name __pycache__ -o -name *.pyc ) -exec rm -rf {} +",
        // A negated test only takes names away.
        ". ! -name *.pyc -delete",
        // `-delete` is not the last word, or is followed by another action.
        ". -name *.pyc -delete -print",
        ". -name *.pyc -print",
        // Another program, option, operand or substitution.
        ". -name *.pyc -exec rm -i {} +",
        ". -name *.pyc -exec rm -f {} extra +",
        ". -name *.pyc -exec rm -f src {} +",
        ". -name *.pyc -exec rm -f {}x +",
        ". -name *.pyc -exec shred -u {} +",
        ". -name *.pyc -execdir rm -f {} +",
        ". -name *.pyc -exec rm -f {} + -exec rm -rf src ;",
        // Symlinks followed, or a root the shell expands.
        "-L . -name *.pyc -delete",
        "$HOME -name *.pyc -delete",
        "~ -name *.pyc -delete",
        "* -name *.pyc -delete",
        "/ -name *.pyc -delete",
        "/ -type d -name __pycache__ -exec rm -rf {} +",
        ".. -name *.pyc -delete",
        "src/../.. -name *.pyc -delete",
        // A test the shape does not read.
        ". -newer x -name *.pyc -delete",
        "",
    ] {
        assert!(!accepted(command), "{command}");
    }
}
