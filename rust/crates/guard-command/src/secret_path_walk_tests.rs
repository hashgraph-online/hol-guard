use super::*;

/// A root this system reads as absolute. The walk clears no other.
const ROOT: &str = if cfg!(windows) {
    "C:/work/example-repo"
} else {
    "/work/example-repo"
};

/// Every part of every table entry, so a new entry is covered when it is added.
fn table_names() -> Vec<String> {
    let mut names: Vec<String> = sensitive_basename_labels()
        .keys()
        .chain(redacted_basename_labels().keys())
        .chain(sensitive_directory_labels().keys())
        .map(|name| (*name).to_owned())
        .collect();
    for entry in sensitive_suffix_labels().keys() {
        names.extend(entry.iter().map(|name| (*name).to_owned()));
    }
    for (entry, _) in sensitive_directory_sequences() {
        names.extend(entry.iter().map(|name| (*name).to_owned()));
    }
    names.extend(
        sensitive_basename_keywords()
            .iter()
            .map(|k| (*k).to_owned()),
    );
    names.extend(
        sensitive_extension_labels()
            .iter()
            .map(|(e, _)| (*e).to_owned()),
    );
    names.extend(
        [
            ".env",
            ".env.local",
            "...",
            "notes.txt",
            "Module.PY",
            "lib-2.so.6",
        ]
        .map(str::to_owned),
    );
    names
}

/// Other spellings of a name that the full check may read as the same one.
fn spellings(name: &str) -> Vec<String> {
    vec![
        name.to_owned(),
        name.to_uppercase(),
        format!("{name}."),
        format!("{name} "),
        format!(" {name}"),
        format!("{name}'"),
        format!("\"{name}\""),
        format!("{name}::$DATA"),
        format!("a\\{name}"),
        format!("{name}\\a"),
        format!("{name}\t"),
        format!("x{name}"),
        format!("{name}x"),
        format!("x{name}y.txt"),
        name.replace('k', "\u{212a}"),
    ]
}

/// Walks as discovery does: a secret folder is not entered.
fn compare(walk: &SecretPathWalk, parent: &str, names: &[String], depth: usize) -> usize {
    let mut secret = 0;
    for name in names {
        let path = format!("{parent}/{name}");
        let full = is_request_secret_path(&path, Some(walk.root), Some(walk.root));
        assert_eq!(walk.is_secret(&path, name), full, "{path:?}");
        if full {
            secret += 1;
        } else if depth > 1 {
            secret += compare(walk, &path, names, depth - 1);
        }
    }
    secret
}

#[test]
fn a_walk_answers_as_the_full_check_does() {
    let root = Path::new(ROOT);
    let walk = SecretPathWalk::new(root);
    assert!(walk.cleared);
    let every: Vec<String> = table_names().iter().flat_map(|n| spellings(n)).collect();
    assert!(compare(&walk, ROOT, &every, 1) > 100);
    // Rules of two and three names, each folder reached by the walk itself.
    assert!(compare(&walk, ROOT, &table_names(), 3) > 1000);
}

#[test]
fn a_folder_spelled_another_way_is_answered_as_the_full_check_does() {
    let root = Path::new(ROOT);
    let walk = SecretPathWalk::new(root);
    let every: Vec<String> = table_names().iter().flat_map(|n| spellings(n)).collect();
    for folder in &every {
        let path = format!("{ROOT}/{folder}");
        if !is_request_secret_path(&path, Some(root), Some(root)) {
            compare(&walk, &path, &table_names(), 1);
        }
    }
}

#[test]
fn a_root_inside_a_secret_folder_clears_nothing() {
    for root in ["/home/example-user/.ssh/notes", "/home/example-user/.gnupg"] {
        let walk = SecretPathWalk::new(Path::new(root));
        assert!(walk.is_secret(&format!("{root}/readme.txt"), "readme.txt"));
    }
}

#[test]
fn a_root_that_ends_in_the_first_half_of_a_rule_still_completes_it() {
    let root = Path::new("/home/example-user/.config/gcloud");
    let walk = SecretPathWalk::new(root);
    let path = "/home/example-user/.config/gcloud/legacy_credentials";
    assert!(walk.is_secret(path, "legacy_credentials"));
    assert!(is_ordinary("compute.json") && !is_ordinary("legacy_credentials"));
}
